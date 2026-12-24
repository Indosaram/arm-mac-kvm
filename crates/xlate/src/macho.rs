// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room 64-bit Mach-O and Fat/Universal binary parser and `arm64e`->ARMv8.2-A transformer.

use crate::error::XlateError;
use crate::isa::{PacClass, rewrite_instruction};

/// 64-bit little-endian Mach-O magic (`MH_MAGIC_64`).
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;

/// Big-endian 32-bit Fat/Universal magic (`FAT_MAGIC`, bytes `CA FE BA BE`).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;

/// Little-endian byte-swapped view of `FAT_MAGIC` (`FAT_CIGAM`).
pub const FAT_CIGAM: u32 = 0xBEBA_FECA;

/// Big-endian 64-bit Fat/Universal magic (`FAT_MAGIC_64`, bytes `CA FE BA BF`).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

/// 64-bit ARM CPU type (`CPU_TYPE_ARM64`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

/// 64-bit x86 CPU type (`CPU_TYPE_X86_64`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

/// Upper capability mask on Mach-O `cpusubtype` (includes `CPU_SUBTYPE_PTRAUTH_ABI = 0x8000_0000`).
pub const CPU_SUBTYPE_MASK: u32 = 0xFF00_0000;

/// Pointer-authentication ABI capability bit (`CPU_SUBTYPE_PTRAUTH_ABI`).
pub const CPU_SUBTYPE_PTRAUTH_ABI: u32 = 0x8000_0000;

/// Generic ARM64 CPU subtype (`CPU_SUBTYPE_ARM64_ALL`).
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;

/// ARM64e CPU subtype (`CPU_SUBTYPE_ARM64E`).
pub const CPU_SUBTYPE_ARM64E: u32 = 2;

/// Load command: 64-bit segment (`LC_SEGMENT_64`).
pub const LC_SEGMENT_64: u32 = 0x19;

/// Load command: code signature blob (`LC_CODE_SIGNATURE`).
pub const LC_CODE_SIGNATURE: u32 = 0x1D;

/// Load command: dyld chained fixups (`LC_DYLD_CHAINED_FIXUPS`).
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

/// Section attribute: section contains only true machine instructions.
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;

/// Section attribute: section contains some machine instructions.
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

const SECTION_TYPE_MASK: u32 = 0x0000_00FF;
const S_ZEROFILL: u32 = 0x01;
const S_GB_ZEROFILL: u32 = 0x0C;
const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;

const MACH_HEADER_64_SIZE: usize = 32;
const SEGMENT_COMMAND_64_SIZE: usize = 72;
const SECTION_64_SIZE: usize = 80;
const LINKEDIT_DATA_CMD_SIZE: usize = 16;
const FAT_HEADER_SIZE: usize = 8;
const FAT_ARCH_SIZE: usize = 20;
const FAT_ARCH_64_SIZE: usize = 32;
const MAX_FAT_ARCHS: u32 = 64;

/// Aggregate statistics reported by Mach-O translation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TranslationStats {
    /// Number of ARM64 / ARM64e Mach-O slices translated.
    pub slices_translated: usize,
    /// Number of non-ARM64 slices preserved untouched inside a Fat/Universal binary.
    pub slices_skipped: usize,
    /// Number of executable sections scanned.
    pub sections_scanned: usize,
    /// Total 32-bit A64 instructions scanned across executable sections.
    pub instructions_scanned: u64,
    /// Total PAC instructions rewritten to ARMv8.2-A equivalents.
    pub instructions_rewritten: u64,
    /// `true` if `CPU_SUBTYPE_ARM64E` was downgraded to `CPU_SUBTYPE_ARM64_ALL`.
    pub subtype_downgraded: bool,
    /// `true` if `LC_DYLD_CHAINED_FIXUPS` was observed and validated.
    pub has_chained_fixups: bool,
    /// `true` if an `LC_CODE_SIGNATURE` was neutralized/invalidated after rewriting.
    pub signature_invalidated: bool,
    /// Rewrites of data-processing 1-source `PAC*`/`AUT*`/`XPAC*` instructions.
    pub pac_data_1src: u64,
    /// Rewrites of hint-space `PAC*`/`AUT*`/`XPACLRI` instructions.
    pub pac_hint: u64,
    /// Rewrites of `PACGA` instructions.
    pub pac_ga: u64,
    /// Rewrites of authenticated branch instructions (`BRAA*`, `BRAB*`, `BLRAA*`, `BLRAB*`).
    pub pac_branch: u64,
    /// Rewrites of authenticated return instructions (`RETAA`, `RETAB`, `ERETAA`, `ERETAB`).
    pub pac_return: u64,
    /// Rewrites of authenticated load instructions (`LDRAA`, `LDRAB`).
    pub pac_load: u64,
}

impl TranslationStats {
    /// Records a single rewritten instruction under its `PacClass`.
    pub fn record_rewrite(&mut self, class: PacClass) {
        self.instructions_rewritten += 1;
        match class {
            PacClass::Data1Src => self.pac_data_1src += 1,
            PacClass::Hint => self.pac_hint += 1,
            PacClass::GenericAuth => self.pac_ga += 1,
            PacClass::Branch => self.pac_branch += 1,
            PacClass::Return => self.pac_return += 1,
            PacClass::Load => self.pac_load += 1,
        }
    }

    /// Merges statistics from another translated slice into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.slices_translated += other.slices_translated;
        self.slices_skipped += other.slices_skipped;
        self.sections_scanned += other.sections_scanned;
        self.instructions_scanned += other.instructions_scanned;
        self.instructions_rewritten += other.instructions_rewritten;
        self.subtype_downgraded |= other.subtype_downgraded;
        self.has_chained_fixups |= other.has_chained_fixups;
        self.signature_invalidated |= other.signature_invalidated;
        self.pac_data_1src += other.pac_data_1src;
        self.pac_hint += other.pac_hint;
        self.pac_ga += other.pac_ga;
        self.pac_branch += other.pac_branch;
        self.pac_return += other.pac_return;
        self.pac_load += other.pac_load;
    }
}

/// Translates an ARM64/ARM64e thin or Fat/Universal Mach-O byte slice, returning
/// the translated binary buffer and `TranslationStats`.
pub fn translate_macho_bytes(input: &[u8]) -> Result<(Vec<u8>, TranslationStats), XlateError> {
    let mut output = input.to_vec();
    let stats = translate_macho_in_place(&mut output)?;
    Ok((output, stats))
}

/// Translates an ARM64/ARM64e thin or Fat/Universal Mach-O buffer in place.
pub fn translate_macho_in_place(buf: &mut [u8]) -> Result<TranslationStats, XlateError> {
    if buf.len() < 4 {
        return Err(XlateError::MalformedMachO(format!(
            "buffer too small for Mach-O magic ({} bytes)",
            buf.len()
        )));
    }

    let magic_le = read_u32_le(buf, 0)?;
    let magic_be = read_u32_be(buf, 0)?;

    if magic_le == MH_MAGIC_64 {
        translate_thin_macho_64(buf)
    } else if magic_be == FAT_MAGIC || magic_le == FAT_CIGAM {
        translate_fat_macho(buf, false)
    } else if magic_be == FAT_MAGIC_64 {
        translate_fat_macho(buf, true)
    } else {
        Err(XlateError::MalformedMachO(format!(
            "unrecognized Mach-O magic: le=0x{magic_le:08x} be=0x{magic_be:08x}"
        )))
    }
}

fn translate_fat_macho(buf: &mut [u8], is_64: bool) -> Result<TranslationStats, XlateError> {
    if buf.len() < FAT_HEADER_SIZE {
        return Err(XlateError::MalformedMachO(format!(
            "truncated Fat header: need {FAT_HEADER_SIZE} bytes, have {}",
            buf.len()
        )));
    }

    let nfat_arch = read_u32_be(buf, 4)?;
    if nfat_arch == 0 || nfat_arch > MAX_FAT_ARCHS {
        return Err(XlateError::MalformedMachO(format!(
            "invalid Fat nfat_arch count: {nfat_arch}"
        )));
    }

    let entry_size = if is_64 {
        FAT_ARCH_64_SIZE
    } else {
        FAT_ARCH_SIZE
    };
    let table_bytes = (nfat_arch as usize)
        .checked_mul(entry_size)
        .and_then(|n| n.checked_add(FAT_HEADER_SIZE))
        .ok_or_else(|| XlateError::MalformedMachO("Fat arch table size overflow".into()))?;

    if table_bytes > buf.len() {
        return Err(XlateError::TruncatedSlice {
            expected: table_bytes,
            actual: buf.len(),
            context: "Fat architecture table",
        });
    }

    // Collect validated descriptors first so we can mutably borrow slices cleanly.
    let mut entries = Vec::with_capacity(nfat_arch as usize);
    for idx in 0..(nfat_arch as usize) {
        let base = FAT_HEADER_SIZE + idx * entry_size;
        let cputype = read_u32_be(buf, base)?;
        let cpusubtype = read_u32_be(buf, base + 4)?;
        let (offset, size) = if is_64 {
            let off = read_u64_be(buf, base + 8)?;
            let sz = read_u64_be(buf, base + 16)?;
            (
                usize::try_from(off).map_err(|_| {
                    XlateError::MalformedMachO("Fat64 slice offset overflows usize".into())
                })?,
                usize::try_from(sz).map_err(|_| {
                    XlateError::MalformedMachO("Fat64 slice size overflows usize".into())
                })?,
            )
        } else {
            (
                read_u32_be(buf, base + 8)? as usize,
                read_u32_be(buf, base + 12)? as usize,
            )
        };

        let end = offset
            .checked_add(size)
            .ok_or_else(|| XlateError::MalformedMachO("Fat slice offset + size overflow".into()))?;
        if offset < table_bytes {
            return Err(XlateError::MalformedMachO(format!(
                "Fat slice {idx} offset 0x{offset:x} overlaps Fat header (ends at 0x{table_bytes:x})"
            )));
        }
        if end > buf.len() {
            return Err(XlateError::TruncatedSlice {
                expected: end,
                actual: buf.len(),
                context: "Fat architecture slice",
            });
        }
        entries.push((base, cputype, cpusubtype, offset, size));
    }

    let mut total = TranslationStats::default();
    let mut first_unsupported_cputype: Option<u32> = None;

    for (entry_base, cputype, cpusubtype, offset, size) in entries {
        if cputype != CPU_TYPE_ARM64 {
            first_unsupported_cputype.get_or_insert(cputype);
            total.slices_skipped += 1;
            continue;
        }

        let slice_stats = translate_thin_macho_64(&mut buf[offset..offset + size])?;
        total.merge(&slice_stats);

        if (cpusubtype & !CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E {
            write_u32_be(buf, entry_base + 4, CPU_SUBTYPE_ARM64_ALL)?;
            total.subtype_downgraded = true;
        }
    }

    if total.slices_translated == 0 {
        return Err(XlateError::UnsupportedArch {
            cputype: first_unsupported_cputype.unwrap_or(0),
        });
    }

    Ok(total)
}

fn translate_thin_macho_64(slice: &mut [u8]) -> Result<TranslationStats, XlateError> {
    if slice.len() < MACH_HEADER_64_SIZE {
        return Err(XlateError::MalformedMachO(format!(
            "truncated mach_header_64: need {MACH_HEADER_64_SIZE} bytes, have {}",
            slice.len()
        )));
    }

    let magic = read_u32_le(slice, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(XlateError::MalformedMachO(format!(
            "expected MH_MAGIC_64 (0x{MH_MAGIC_64:08x}), got 0x{magic:08x}"
        )));
    }

    let cputype = read_u32_le(slice, 4)?;
    if cputype != CPU_TYPE_ARM64 {
        return Err(XlateError::UnsupportedArch { cputype });
    }

    let cpusubtype = read_u32_le(slice, 8)?;
    let ncmds = read_u32_le(slice, 16)?;
    let sizeofcmds = read_u32_le(slice, 20)? as usize;

    let cmds_end = MACH_HEADER_64_SIZE
        .checked_add(sizeofcmds)
        .ok_or_else(|| XlateError::MalformedMachO("sizeofcmds overflow".into()))?;
    if cmds_end > slice.len() {
        return Err(XlateError::MalformedMachO(format!(
            "load commands extend past EOF: header+sizeofcmds={cmds_end}, len={}",
            slice.len()
        )));
    }

    let mut stats = TranslationStats {
        slices_translated: 1,
        ..TranslationStats::default()
    };

    // Pass 1: parse and validate all load commands, collecting executable sections and
    // code-signature metadata without mutating the buffer yet.
    let mut exec_sections: Vec<(usize, usize, bool)> = Vec::new();
    let mut code_sig_cmd: Option<(usize, usize, usize, usize, bool)> = None;

    let mut cursor = MACH_HEADER_64_SIZE;
    for cmd_idx in 0..ncmds {
        if cursor + 8 > cmds_end {
            return Err(XlateError::MalformedMachO(format!(
                "load command {cmd_idx} truncated at offset 0x{cursor:x}"
            )));
        }
        let cmd = read_u32_le(slice, cursor)?;
        let cmdsize = read_u32_le(slice, cursor + 4)? as usize;
        if cmdsize < 8 || !cmdsize.is_multiple_of(4) {
            return Err(XlateError::MalformedMachO(format!(
                "load command {cmd_idx} has invalid cmdsize {cmdsize}"
            )));
        }
        let next_cursor = cursor
            .checked_add(cmdsize)
            .ok_or_else(|| XlateError::MalformedMachO("load command size overflow".into()))?;
        if next_cursor > cmds_end {
            return Err(XlateError::MalformedMachO(format!(
                "load command {cmd_idx} (cmd=0x{cmd:x}, size={cmdsize}) exceeds sizeofcmds"
            )));
        }

        match cmd {
            LC_SEGMENT_64 => {
                parse_segment_64(slice, cursor, cmdsize, &mut exec_sections)?;
            }
            LC_DYLD_CHAINED_FIXUPS => {
                if cmdsize < LINKEDIT_DATA_CMD_SIZE {
                    return Err(XlateError::MalformedMachO(
                        "LC_DYLD_CHAINED_FIXUPS cmdsize < 16".into(),
                    ));
                }
                let dataoff = read_u32_le(slice, cursor + 8)? as usize;
                let datasize = read_u32_le(slice, cursor + 12)? as usize;
                let end = dataoff.checked_add(datasize).ok_or_else(|| {
                    XlateError::MalformedMachO("LC_DYLD_CHAINED_FIXUPS bounds overflow".into())
                })?;
                if end > slice.len() {
                    return Err(XlateError::TruncatedSlice {
                        expected: end,
                        actual: slice.len(),
                        context: "LC_DYLD_CHAINED_FIXUPS payload",
                    });
                }
                stats.has_chained_fixups = true;
            }
            LC_CODE_SIGNATURE => {
                if cmdsize < LINKEDIT_DATA_CMD_SIZE {
                    return Err(XlateError::MalformedMachO(
                        "LC_CODE_SIGNATURE cmdsize < 16".into(),
                    ));
                }
                let dataoff = read_u32_le(slice, cursor + 8)? as usize;
                let datasize = read_u32_le(slice, cursor + 12)? as usize;
                let end = dataoff.checked_add(datasize).ok_or_else(|| {
                    XlateError::MalformedMachO("LC_CODE_SIGNATURE bounds overflow".into())
                })?;
                if end > slice.len() {
                    return Err(XlateError::TruncatedSlice {
                        expected: end,
                        actual: slice.len(),
                        context: "LC_CODE_SIGNATURE payload",
                    });
                }
                let is_last = cmd_idx + 1 == ncmds && next_cursor == cmds_end;
                code_sig_cmd = Some((cursor, cmdsize, dataoff, datasize, is_last));
            }
            _ => {}
        }

        cursor = next_cursor;
    }

    // Pass 2: rewrite executable sections word-by-word.
    for (sect_off, sect_size, pure_insns) in exec_sections {
        stats.sections_scanned += 1;
        if pure_insns && !sect_size.is_multiple_of(4) {
            return Err(XlateError::InvalidSegment(format!(
                "pure-instruction section at 0x{sect_off:x} has unaligned size {sect_size}"
            )));
        }
        let aligned_len = sect_size - (sect_size % 4);
        let section_bytes = &mut slice[sect_off..sect_off + aligned_len];
        for chunk in section_bytes.chunks_exact_mut(4) {
            let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            stats.instructions_scanned += 1;
            let res = rewrite_instruction(word)?;
            if let Some(class) = res.pac_class {
                chunk.copy_from_slice(&res.rewritten.to_le_bytes());
                stats.record_rewrite(class);
            }
        }
    }

    // Pass 3: downgrade CPU_SUBTYPE_ARM64E -> CPU_SUBTYPE_ARM64_ALL (clearing ptrauth ABI mask).
    if (cpusubtype & !CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E {
        write_u32_le(slice, 8, CPU_SUBTYPE_ARM64_ALL)?;
        stats.subtype_downgraded = true;
    }

    // Pass 4: neutralize broken ad-hoc / Apple code signature if binary was modified.
    if let Some((cmd_off, cmd_size, dataoff, datasize, is_last)) = code_sig_cmd
        && (stats.instructions_rewritten > 0 || stats.subtype_downgraded)
    {
        if datasize > 0 {
            slice[dataoff..dataoff + datasize].fill(0);
        }
        if is_last {
            slice[cmd_off..cmd_off + cmd_size].fill(0);
            write_u32_le(slice, 16, ncmds - 1)?;
            write_u32_le(slice, 20, (sizeofcmds - cmd_size) as u32)?;
        } else {
            write_u32_le(slice, cmd_off + 8, 0)?;
            write_u32_le(slice, cmd_off + 12, 0)?;
        }
        stats.signature_invalidated = true;
    }

    Ok(stats)
}

fn parse_segment_64(
    slice: &[u8],
    cmd_off: usize,
    cmdsize: usize,
    exec_sections: &mut Vec<(usize, usize, bool)>,
) -> Result<(), XlateError> {
    if cmdsize < SEGMENT_COMMAND_64_SIZE {
        return Err(XlateError::InvalidSegment(format!(
            "LC_SEGMENT_64 cmdsize {cmdsize} < {SEGMENT_COMMAND_64_SIZE}"
        )));
    }

    let segname = read_fixed_cstr(&slice[cmd_off + 8..cmd_off + 24]);
    let fileoff = read_u64_le(slice, cmd_off + 40)?;
    let filesize = read_u64_le(slice, cmd_off + 48)?;
    let nsects = read_u32_le(slice, cmd_off + 64)? as usize;

    let seg_end = fileoff.checked_add(filesize).ok_or_else(|| {
        XlateError::InvalidSegment(format!("segment '{segname}' bounds overflow"))
    })?;
    if seg_end > slice.len() as u64 {
        return Err(XlateError::InvalidSegment(format!(
            "segment '{segname}' (off=0x{fileoff:x}, size=0x{filesize:x}) exceeds slice length 0x{:x}",
            slice.len()
        )));
    }

    let required_cmdsize = nsects
        .checked_mul(SECTION_64_SIZE)
        .and_then(|n| n.checked_add(SEGMENT_COMMAND_64_SIZE))
        .ok_or_else(|| XlateError::InvalidSegment("section_64 count overflow".into()))?;
    if required_cmdsize > cmdsize {
        return Err(XlateError::InvalidSegment(format!(
            "segment '{segname}' declares {nsects} sections requiring {required_cmdsize} bytes, cmdsize is {cmdsize}"
        )));
    }

    for i in 0..nsects {
        let sect_off = cmd_off + SEGMENT_COMMAND_64_SIZE + i * SECTION_64_SIZE;
        let sectname = read_fixed_cstr(&slice[sect_off..sect_off + 16]);
        let sect_segname = read_fixed_cstr(&slice[sect_off + 16..sect_off + 32]);
        let size = read_u64_le(slice, sect_off + 40)?;
        let offset = read_u32_le(slice, sect_off + 48)? as usize;
        let flags = read_u32_le(slice, sect_off + 64)?;

        let sect_type = flags & SECTION_TYPE_MASK;
        if matches!(
            sect_type,
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        ) {
            continue;
        }

        let has_pure = (flags & S_ATTR_PURE_INSTRUCTIONS) != 0;
        let has_some = (flags & S_ATTR_SOME_INSTRUCTIONS) != 0;
        let is_named_exec = matches!(segname, "__TEXT" | "__TEXT_EXEC")
            && matches!(sect_segname, "__TEXT" | "__TEXT_EXEC" | "")
            && matches!(
                sectname,
                "__text" | "__stubs" | "__auth_stubs" | "__stub_helper"
            );

        if !(has_pure || has_some || is_named_exec) || size == 0 {
            continue;
        }

        let size_usize = usize::try_from(size).map_err(|_| {
            XlateError::InvalidSegment(format!("section '{sectname}' size overflows usize"))
        })?;
        let end = offset.checked_add(size_usize).ok_or_else(|| {
            XlateError::InvalidSegment(format!("section '{sectname}' offset+size overflow"))
        })?;
        if end > slice.len() {
            return Err(XlateError::InvalidSegment(format!(
                "section '{segname},{sectname}' (off=0x{offset:x}, size=0x{size_usize:x}) exceeds slice length 0x{:x}",
                slice.len()
            )));
        }

        exec_sections.push((offset, size_usize, has_pure));
    }

    Ok(())
}

fn read_fixed_cstr(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, XlateError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| XlateError::MalformedMachO("u32 offset overflow".into()))?;
    let bytes: [u8; 4] = buf
        .get(offset..end)
        .ok_or(XlateError::TruncatedSlice {
            expected: end,
            actual: buf.len(),
            context: "u32_le field",
        })?
        .try_into()
        .expect("slice len is 4");
    Ok(u32::from_le_bytes(bytes))
}

#[inline]
fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, XlateError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| XlateError::MalformedMachO("u64 offset overflow".into()))?;
    let bytes: [u8; 8] = buf
        .get(offset..end)
        .ok_or(XlateError::TruncatedSlice {
            expected: end,
            actual: buf.len(),
            context: "u64_le field",
        })?
        .try_into()
        .expect("slice len is 8");
    Ok(u64::from_le_bytes(bytes))
}

#[inline]
fn read_u32_be(buf: &[u8], offset: usize) -> Result<u32, XlateError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| XlateError::MalformedMachO("u32 offset overflow".into()))?;
    let bytes: [u8; 4] = buf
        .get(offset..end)
        .ok_or(XlateError::TruncatedSlice {
            expected: end,
            actual: buf.len(),
            context: "u32_be field",
        })?
        .try_into()
        .expect("slice len is 4");
    Ok(u32::from_be_bytes(bytes))
}

#[inline]
fn read_u64_be(buf: &[u8], offset: usize) -> Result<u64, XlateError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| XlateError::MalformedMachO("u64 offset overflow".into()))?;
    let bytes: [u8; 8] = buf
        .get(offset..end)
        .ok_or(XlateError::TruncatedSlice {
            expected: end,
            actual: buf.len(),
            context: "u64_be field",
        })?
        .try_into()
        .expect("slice len is 8");
    Ok(u64::from_be_bytes(bytes))
}

#[inline]
fn write_u32_le(buf: &mut [u8], offset: usize, val: u32) -> Result<(), XlateError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| XlateError::MalformedMachO("u32 write offset overflow".into()))?;
    let actual = buf.len();
    let dst = buf.get_mut(offset..end).ok_or(XlateError::TruncatedSlice {
        expected: end,
        actual,
        context: "u32_le write",
    })?;
    dst.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

#[inline]
fn write_u32_be(buf: &mut [u8], offset: usize, val: u32) -> Result<(), XlateError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| XlateError::MalformedMachO("u32 write offset overflow".into()))?;
    let actual = buf.len();
    let dst = buf.get_mut(offset..end).ok_or(XlateError::TruncatedSlice {
        expected: end,
        actual,
        context: "u32_be write",
    })?;
    dst.copy_from_slice(&val.to_be_bytes());
    Ok(())
}
