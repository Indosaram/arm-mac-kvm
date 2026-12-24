// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room `dyld_shared_cache` parser and bounded-memory streaming translator.
//!
//! Parses Apple `dyld_v1   arm64e` cache headers, `dyld_cache_mapping_info` tables, and
//! `dyld_subcache_entry` arrays (`.01`, `.02`, `.symbols`), then streams executable
//! mappings (`initProt & VM_PROT_EXECUTE != 0`) through a fixed-size buffer (1 MiB by
//! default) applying [`crate::isa::rewrite_instruction`] and optional [`crate::fips`]
//! integrity-check neutralization.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::XlateError;
use crate::fips::{
    FipsPatchSite, FipsProfile, bytes_to_hex, max_pattern_words, patch_fips_in_slice,
};
use crate::isa::{PacClass, rewrite_instruction};

/// Primary 16-byte `dyld_shared_cache` magic for `arm64e`.
pub const DYLD_MAGIC_ARM64E: [u8; 16] = *b"dyld_v1   arm64e";

/// Alternate 16-byte `dyld_shared_cache` magic for `arm64e` (NUL-terminated).
pub const DYLD_MAGIC_ARM64E_ALT: [u8; 16] = *b"dyld_v1  arm64e\0";

/// 16-byte `dyld_shared_cache` magic for plain `arm64` (NUL-terminated).
pub const DYLD_MAGIC_ARM64: [u8; 16] = *b"dyld_v1   arm64\0";

/// Alternate 16-byte `dyld_shared_cache` magic for plain `arm64`.
pub const DYLD_MAGIC_ARM64_ALT: [u8; 16] = *b"dyld_v1    arm64";

/// Mach virtual memory protection flag: readable.
pub const VM_PROT_READ: u32 = 0x01;

/// Mach virtual memory protection flag: writable.
pub const VM_PROT_WRITE: u32 = 0x02;

/// Mach virtual memory protection flag: executable.
pub const VM_PROT_EXECUTE: u32 = 0x04;

/// Default bounded streaming buffer size (1 MiB).
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

/// Minimum `dyld_cache_header` size covering magic, mappings, base address, and code signature.
pub const DYLD_MIN_HEADER_SIZE: usize = 0x38;

/// Header offset of `subCacheArrayOffset` (`u32`) in modern `dyld_cache_header`.
pub const DYLD_SUBCACHE_ARRAY_OFFSET_POS: usize = 0x168;

/// Header offset of `subCacheArrayCount` (`u32`) in modern `dyld_cache_header`.
pub const DYLD_SUBCACHE_ARRAY_COUNT_POS: usize = 0x16C;

/// Minimum header size required for `subCacheArrayOffset`/`subCacheArrayCount` to be present.
pub const DYLD_SUBCACHE_HEADER_MIN_SIZE: usize = 0x170;

/// Byte size of one `dyld_cache_mapping_info` record.
pub const DYLD_MAPPING_INFO_SIZE: usize = 32;

/// Byte size of a v2 `dyld_subcache_entry` (`uuid[16] + cacheVMOffset(u64) + fileSuffix[32]`).
pub const DYLD_SUBCACHE_ENTRY_V2_SIZE: usize = 56;

/// Byte size of a v1 `dyld_subcache_entry` (`uuid[16] + cacheVMOffset(u64)`).
pub const DYLD_SUBCACHE_ENTRY_V1_SIZE: usize = 24;

const MAX_MAPPING_COUNT: u32 = 64;
const MAX_SUBCACHE_COUNT: u32 = 256;

/// Parsed `dyld_cache_mapping_info` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldMappingInfo {
    /// Virtual address in the shared cache address space.
    pub address: u64,
    /// Size of the mapping in bytes.
    pub size: u64,
    /// File offset within this cache or subcache file.
    pub file_offset: u64,
    /// Maximum Mach VM protection flags.
    pub max_prot: u32,
    /// Initial Mach VM protection flags.
    pub init_prot: u32,
}

impl DyldMappingInfo {
    /// Returns `true` if this mapping has `VM_PROT_EXECUTE` set in `init_prot`.
    #[inline]
    pub const fn is_executable(&self) -> bool {
        (self.init_prot & VM_PROT_EXECUTE) != 0
    }
}

/// Parsed `dyld_subcache_entry` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldSubcacheEntry {
    /// 16-byte subcache UUID.
    pub uuid: [u8; 16],
    /// VM offset from the main cache base address.
    pub cache_vm_offset: u64,
    /// Filename suffix appended to the main cache path (for example `".01"`, `".02"`, `".symbols"`).
    pub file_suffix: String,
}

/// Parsed `dyld_cache_header` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyldCacheHeader {
    /// Raw 16-byte magic string.
    pub magic: [u8; 16],
    /// File offset of the `dyld_cache_mapping_info` array.
    pub mapping_offset: u32,
    /// Number of `dyld_cache_mapping_info` entries.
    pub mapping_count: u32,
    /// Base virtual address of the shared cache.
    pub dyld_base_address: u64,
    /// File offset of the code signature blob (if present).
    pub code_signature_offset: u64,
    /// Byte length of the code signature blob (if present).
    pub code_signature_size: u64,
    /// File offset of the `dyld_subcache_entry` array (`0` if absent).
    pub subcache_array_offset: u32,
    /// Number of subcache entries (`0` if absent).
    pub subcache_array_count: u32,
    /// Parsed mappings for this cache file.
    pub mappings: Vec<DyldMappingInfo>,
    /// Parsed subcache entries (populated on the primary cache file).
    pub subcaches: Vec<DyldSubcacheEntry>,
}

impl DyldCacheHeader {
    /// Returns `true` if this header carries an `arm64e` magic string.
    pub fn is_arm64e(&self) -> bool {
        self.magic == DYLD_MAGIC_ARM64E || self.magic == DYLD_MAGIC_ARM64E_ALT
    }
}

/// Options controlling streaming `dyld_shared_cache` translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DyldTranslateOptions {
    /// Bounded I/O buffer size in bytes (defaults to [`DEFAULT_CHUNK_SIZE`] = 1 MiB).
    pub chunk_size: usize,
    /// Target profile for FIPS integrity pattern matching.
    pub profile: FipsProfile,
    /// Whether to locate and neutralize `corecrypto` FIPS `__TEXT_EXEC` integrity checks.
    pub fips_bypass: bool,
}

impl Default for DyldTranslateOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            profile: FipsProfile::Auto,
            fips_bypass: false,
        }
    }
}

/// Audit report produced by streaming `dyld_shared_cache` translation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DyldTranslationReport {
    /// Path to the primary input cache file.
    pub input_path: String,
    /// Path to the primary output cache file.
    pub output_path: String,
    /// Profile used for translation and FIPS scanning.
    pub profile: String,
    /// Whether FIPS bypass was enabled.
    pub fips_bypass_enabled: bool,
    /// Total cache files processed (1 primary cache + N discovered subcaches).
    pub subcaches_processed: usize,
    /// Suffixes of subcaches processed alongside the primary cache (e.g. `[".01", ".02", ".symbols"]`).
    pub subcache_names: Vec<String>,
    /// Number of executable mappings translated across all cache files.
    pub executable_mappings: usize,
    /// Total 32-bit A64 instructions scanned across executable mappings.
    pub instructions_scanned: u64,
    /// Total PAC instructions rewritten to ARMv8.2-A equivalents.
    pub instructions_rewritten: u64,
    /// Rewrites of data-processing 1-source `PAC*`/`AUT*`/`XPAC*` instructions.
    pub pac_data_1src: u64,
    /// Rewrites of hint-space `PAC*`/`AUT*`/`XPACLRI` instructions.
    pub pac_hint: u64,
    /// Rewrites of `PACGA` instructions.
    pub pac_ga: u64,
    /// Rewrites of authenticated indirect branch instructions.
    pub pac_branch: u64,
    /// Rewrites of authenticated return instructions.
    pub pac_return: u64,
    /// Rewrites of authenticated load instructions.
    pub pac_load: u64,
    /// Number of `corecrypto` FIPS integrity verification sites patched.
    pub fips_sites_patched: usize,
    /// Detailed records of every patched FIPS site.
    pub fips_sites: Vec<FipsPatchSite>,
    /// Total bytes streamed through bounded I/O buffers.
    pub bytes_streamed: u64,
    /// Peak chunk buffer size allocated during streaming (bytes).
    pub peak_chunk_bytes: usize,
    /// Whether at least one cache header magic was downgraded from `arm64e` to `arm64`.
    pub header_downgraded: bool,
}

impl DyldTranslationReport {
    fn record_rewrite(&mut self, class: PacClass) {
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

    /// Serializes this audit report as pretty-printed JSON using only `std`.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"format\": \"dyld_shared_cache\",\n");
        out.push_str(&format!(
            "  \"input\": \"{}\",\n",
            json_escape(&self.input_path)
        ));
        out.push_str(&format!(
            "  \"output\": \"{}\",\n",
            json_escape(&self.output_path)
        ));
        out.push_str(&format!(
            "  \"profile\": \"{}\",\n",
            json_escape(&self.profile)
        ));
        out.push_str(&format!(
            "  \"fips_bypass_enabled\": {},\n",
            self.fips_bypass_enabled
        ));
        out.push_str(&format!(
            "  \"subcaches_processed\": {},\n",
            self.subcaches_processed
        ));
        out.push_str("  \"subcache_names\": [");
        for (i, name) in self.subcache_names.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push('"');
            out.push_str(&json_escape(name));
            out.push('"');
        }
        out.push_str("],\n");
        out.push_str(&format!(
            "  \"executable_mappings\": {},\n",
            self.executable_mappings
        ));
        out.push_str(&format!(
            "  \"instructions_scanned\": {},\n",
            self.instructions_scanned
        ));
        out.push_str(&format!(
            "  \"instructions_rewritten\": {},\n",
            self.instructions_rewritten
        ));
        out.push_str("  \"pac_rewrites\": {\n");
        out.push_str(&format!("    \"data_1src\": {},\n", self.pac_data_1src));
        out.push_str(&format!("    \"hint\": {},\n", self.pac_hint));
        out.push_str(&format!("    \"generic_auth\": {},\n", self.pac_ga));
        out.push_str(&format!("    \"branch\": {},\n", self.pac_branch));
        out.push_str(&format!("    \"return\": {},\n", self.pac_return));
        out.push_str(&format!("    \"load\": {}\n", self.pac_load));
        out.push_str("  },\n");
        out.push_str(&format!(
            "  \"fips_sites_patched\": {},\n",
            self.fips_sites_patched
        ));
        out.push_str("  \"fips_sites\": [");
        if !self.fips_sites.is_empty() {
            out.push('\n');
            for (i, site) in self.fips_sites.iter().enumerate() {
                out.push_str("    {\n");
                out.push_str(&format!("      \"offset\": {},\n", site.offset));
                out.push_str(&format!(
                    "      \"profile\": \"{}\",\n",
                    json_escape(&site.profile)
                ));
                out.push_str(&format!(
                    "      \"signature\": \"{}\",\n",
                    json_escape(&site.signature)
                ));
                out.push_str(&format!(
                    "      \"matched_hex\": \"{}\",\n",
                    bytes_to_hex(&site.matched_bytes)
                ));
                out.push_str(&format!(
                    "      \"patched_hex\": \"{}\"\n",
                    bytes_to_hex(&site.patched_bytes)
                ));
                if i + 1 < self.fips_sites.len() {
                    out.push_str("    },\n");
                } else {
                    out.push_str("    }\n");
                }
            }
            out.push_str("  ");
        }
        out.push_str("],\n");
        out.push_str(&format!("  \"bytes_streamed\": {},\n", self.bytes_streamed));
        out.push_str(&format!(
            "  \"peak_chunk_bytes\": {},\n",
            self.peak_chunk_bytes
        ));
        out.push_str(&format!(
            "  \"header_downgraded\": {}\n",
            self.header_downgraded
        ));
        out.push_str("}\n");
        out
    }
}

/// Returns `true` if `head` begins with a `dyld_v1` shared-cache magic prefix.
pub fn is_dyld_shared_cache_magic(head: &[u8]) -> bool {
    head.len() >= 7 && &head[..7] == b"dyld_v1"
}

/// Parses a `dyld_cache_header`, its `dyld_cache_mapping_info` entries, and any
/// `dyld_subcache_entry` descriptors from an open cache file without loading the entire file.
pub fn parse_dyld_header_from_file(file: &mut File) -> Result<DyldCacheHeader, XlateError> {
    let file_len = file.metadata()?.len();
    if file_len < DYLD_MIN_HEADER_SIZE as u64 {
        return Err(XlateError::MalformedDyldCache(format!(
            "file too small for dyld_cache_header: need at least {DYLD_MIN_HEADER_SIZE} bytes, have {file_len}"
        )));
    }

    let header_read_len = (file_len as usize).min(DYLD_SUBCACHE_HEADER_MIN_SIZE);
    let mut hdr = vec![0u8; header_read_len];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr)?;

    let mut magic = [0u8; 16];
    magic.copy_from_slice(&hdr[0..16]);
    if !is_supported_arm64_dyld_magic(&magic) {
        let preview = String::from_utf8_lossy(&magic)
            .trim_end_matches('\0')
            .to_string();
        return Err(XlateError::MalformedDyldCache(format!(
            "unsupported or unrecognized dyld_shared_cache magic: '{preview}'"
        )));
    }

    let mapping_offset = read_u32_le(&hdr, 0x10);
    let mapping_count = read_u32_le(&hdr, 0x14);
    let dyld_base_address = read_u64_le(&hdr, 0x20);
    let code_signature_offset = read_u64_le(&hdr, 0x28);
    let code_signature_size = read_u64_le(&hdr, 0x30);

    if mapping_count > MAX_MAPPING_COUNT {
        return Err(XlateError::MalformedDyldCache(format!(
            "implausible mappingCount {mapping_count} (max {MAX_MAPPING_COUNT})"
        )));
    }
    if (mapping_offset as usize) < DYLD_MIN_HEADER_SIZE && mapping_count > 0 {
        return Err(XlateError::MalformedDyldCache(format!(
            "mappingOffset 0x{mapping_offset:x} overlaps dyld_cache_header"
        )));
    }

    let mappings_bytes = (mapping_count as u64)
        .checked_mul(DYLD_MAPPING_INFO_SIZE as u64)
        .ok_or_else(|| XlateError::MalformedDyldCache("mapping table size overflow".into()))?;
    let mappings_end = (mapping_offset as u64)
        .checked_add(mappings_bytes)
        .ok_or_else(|| XlateError::MalformedDyldCache("mapping table end overflow".into()))?;
    if mappings_end > file_len {
        return Err(XlateError::MalformedDyldCache(format!(
            "mapping table (offset=0x{mapping_offset:x}, count={mapping_count}) exceeds file size {file_len}"
        )));
    }

    let mut mappings = Vec::with_capacity(mapping_count as usize);
    if mapping_count > 0 {
        let mut raw_mappings = vec![0u8; mappings_bytes as usize];
        file.seek(SeekFrom::Start(mapping_offset as u64))?;
        file.read_exact(&mut raw_mappings)?;
        for idx in 0..(mapping_count as usize) {
            let base = idx * DYLD_MAPPING_INFO_SIZE;
            let address = read_u64_le(&raw_mappings, base);
            let size = read_u64_le(&raw_mappings, base + 8);
            let file_offset = read_u64_le(&raw_mappings, base + 16);
            let max_prot = read_u32_le(&raw_mappings, base + 24);
            let init_prot = read_u32_le(&raw_mappings, base + 28);

            let map_end = file_offset.checked_add(size).ok_or_else(|| {
                XlateError::MalformedDyldCache(format!("mapping {idx} offset+size overflow"))
            })?;
            if map_end > file_len {
                return Err(XlateError::MalformedDyldCache(format!(
                    "mapping {idx} (fileOffset=0x{file_offset:x}, size=0x{size:x}) exceeds file size 0x{file_len:x}"
                )));
            }

            mappings.push(DyldMappingInfo {
                address,
                size,
                file_offset,
                max_prot,
                init_prot,
            });
        }
    }

    let (subcache_array_offset, subcache_array_count, subcaches) = if (mapping_offset as usize)
        >= DYLD_SUBCACHE_HEADER_MIN_SIZE
        && hdr.len() >= DYLD_SUBCACHE_HEADER_MIN_SIZE
    {
        let sc_off = read_u32_le(&hdr, DYLD_SUBCACHE_ARRAY_OFFSET_POS);
        let sc_cnt = read_u32_le(&hdr, DYLD_SUBCACHE_ARRAY_COUNT_POS);
        let entries = parse_subcache_entries(file, file_len, sc_off, sc_cnt)?;
        (sc_off, sc_cnt, entries)
    } else {
        (0, 0, Vec::new())
    };

    Ok(DyldCacheHeader {
        magic,
        mapping_offset,
        mapping_count,
        dyld_base_address,
        code_signature_offset,
        code_signature_size,
        subcache_array_offset,
        subcache_array_count,
        mappings,
        subcaches,
    })
}

fn parse_subcache_entries(
    file: &mut File,
    file_len: u64,
    offset: u32,
    count: u32,
) -> Result<Vec<DyldSubcacheEntry>, XlateError> {
    if count == 0 || offset == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_SUBCACHE_COUNT {
        return Err(XlateError::MalformedDyldCache(format!(
            "implausible subCacheArrayCount {count} (max {MAX_SUBCACHE_COUNT})"
        )));
    }

    let v2_bytes = (count as u64)
        .checked_mul(DYLD_SUBCACHE_ENTRY_V2_SIZE as u64)
        .ok_or_else(|| XlateError::MalformedDyldCache("subCacheArray v2 size overflow".into()))?;
    let v2_end = (offset as u64)
        .checked_add(v2_bytes)
        .ok_or_else(|| XlateError::MalformedDyldCache("subCacheArray v2 end overflow".into()))?;

    if v2_end <= file_len {
        let mut raw = vec![0u8; v2_bytes as usize];
        file.seek(SeekFrom::Start(offset as u64))?;
        file.read_exact(&mut raw)?;
        let looks_like_v2 = (0..(count as usize)).all(|idx| {
            let suffix = read_cstr(
                &raw[idx * DYLD_SUBCACHE_ENTRY_V2_SIZE + 24
                    ..(idx + 1) * DYLD_SUBCACHE_ENTRY_V2_SIZE],
            );
            suffix.starts_with('.') && suffix.len() >= 2
        });
        if looks_like_v2 {
            let mut entries = Vec::with_capacity(count as usize);
            for idx in 0..(count as usize) {
                let base = idx * DYLD_SUBCACHE_ENTRY_V2_SIZE;
                let mut uuid = [0u8; 16];
                uuid.copy_from_slice(&raw[base..base + 16]);
                let cache_vm_offset = read_u64_le(&raw, base + 16);
                let file_suffix = read_cstr(&raw[base + 24..base + 56]).to_string();
                entries.push(DyldSubcacheEntry {
                    uuid,
                    cache_vm_offset,
                    file_suffix,
                });
            }
            return Ok(entries);
        }
    }

    // Fallback to v1 subcache entries (uuid[16] + cacheVMOffset(u64)), deriving `.01`, `.02`, ...
    let v1_bytes = (count as u64)
        .checked_mul(DYLD_SUBCACHE_ENTRY_V1_SIZE as u64)
        .ok_or_else(|| XlateError::MalformedDyldCache("subCacheArray v1 size overflow".into()))?;
    let v1_end = (offset as u64)
        .checked_add(v1_bytes)
        .ok_or_else(|| XlateError::MalformedDyldCache("subCacheArray v1 end overflow".into()))?;
    if v1_end > file_len {
        return Err(XlateError::MalformedDyldCache(format!(
            "subCacheArray (offset=0x{offset:x}, count={count}) exceeds file size {file_len}"
        )));
    }

    let mut raw = vec![0u8; v1_bytes as usize];
    file.seek(SeekFrom::Start(offset as u64))?;
    file.read_exact(&mut raw)?;
    let mut entries = Vec::with_capacity(count as usize);
    for idx in 0..(count as usize) {
        let base = idx * DYLD_SUBCACHE_ENTRY_V1_SIZE;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[base..base + 16]);
        let cache_vm_offset = read_u64_le(&raw, base + 16);
        entries.push(DyldSubcacheEntry {
            uuid,
            cache_vm_offset,
            file_suffix: format!(".{:02}", idx + 1),
        });
    }
    Ok(entries)
}

/// Translates a `dyld_shared_cache` and its discovered subcaches (`.01`, `.02`, `.symbols`)
/// into `output_path` (with matching subcache suffixes) using bounded streaming I/O.
pub fn translate_dyld_cache_file(
    input_path: &Path,
    output_path: &Path,
    options: DyldTranslateOptions,
) -> Result<DyldTranslationReport, XlateError> {
    let mut main_file = File::open(input_path)?;
    let main_header = parse_dyld_header_from_file(&mut main_file)?;

    // Build the ordered list of subcaches to process alongside the main cache.
    let mut subcache_suffixes: Vec<String> = Vec::new();
    for entry in &main_header.subcaches {
        let sc_in = append_suffix(input_path, &entry.file_suffix);
        if !sc_in.exists() {
            return Err(XlateError::SubcacheMissing {
                path: sc_in.display().to_string(),
            });
        }
        if !subcache_suffixes.contains(&entry.file_suffix) {
            subcache_suffixes.push(entry.file_suffix.clone());
        }
    }

    // Also discover a sibling `.symbols` subcache if present on disk and not already listed.
    let symbols_suffix = ".symbols".to_string();
    if !subcache_suffixes.contains(&symbols_suffix)
        && append_suffix(input_path, &symbols_suffix).exists()
    {
        subcache_suffixes.push(symbols_suffix);
    }

    let mut report = DyldTranslationReport {
        input_path: input_path.display().to_string(),
        output_path: output_path.display().to_string(),
        profile: options.profile.as_str().to_string(),
        fips_bypass_enabled: options.fips_bypass,
        ..DyldTranslationReport::default()
    };

    let mut total_exec_bytes: u64 = 0;

    // Translate the primary cache file.
    total_exec_bytes +=
        stream_translate_single_cache(input_path, output_path, &main_header, options, &mut report)?;
    report.subcaches_processed += 1;

    // Translate each discovered subcache file.
    for suffix in &subcache_suffixes {
        let sc_in = append_suffix(input_path, suffix);
        let sc_out = append_suffix(output_path, suffix);
        let mut sc_file = File::open(&sc_in)?;
        let sc_header = parse_dyld_header_from_file(&mut sc_file)?;
        total_exec_bytes +=
            stream_translate_single_cache(&sc_in, &sc_out, &sc_header, options, &mut report)?;
        report.subcaches_processed += 1;
        report.subcache_names.push(suffix.clone());
    }

    report.fips_sites_patched = report.fips_sites.len();
    if options.fips_bypass && report.fips_sites_patched == 0 {
        return Err(XlateError::FipsPatternNotFound {
            profile: options.profile.as_str().to_string(),
            bytes_scanned: total_exec_bytes,
        });
    }

    Ok(report)
}

fn stream_translate_single_cache(
    input_path: &Path,
    output_path: &Path,
    header: &DyldCacheHeader,
    options: DyldTranslateOptions,
    report: &mut DyldTranslationReport,
) -> Result<u64, XlateError> {
    let overlap_bytes = if options.fips_bypass {
        max_pattern_words(options.profile).saturating_sub(1) * 4
    } else {
        0
    };
    let min_chunk = (overlap_bytes + 4).max(64).next_multiple_of(4);
    let chunk_size = options.chunk_size.max(min_chunk).next_multiple_of(4);

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    // Phase 1: stream-copy the full file using a single bounded buffer.
    let mut buf = vec![0u8; chunk_size];
    report.peak_chunk_bytes = report.peak_chunk_bytes.max(buf.len());
    {
        let mut src = File::open(input_path)?;
        let mut dst = File::create(output_path)?;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])?;
            report.bytes_streamed += n as u64;
        }
        dst.flush()?;
    }

    // Phase 2: translate executable mappings in bounded streaming chunks with FIPS overlap.
    let mut out_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(output_path)?;
    let mut file_modified = false;
    let mut exec_bytes_scanned: u64 = 0;

    for mapping in &header.mappings {
        if !mapping.is_executable() || mapping.size < 4 {
            continue;
        }
        report.executable_mappings += 1;
        let aligned_size = mapping.size - (mapping.size % 4);
        exec_bytes_scanned += aligned_size;

        let mut pos: u64 = 0;
        let mut prev_window_len: usize = 0;

        while pos < aligned_size {
            let keep = if pos > 0 && overlap_bytes > 0 {
                overlap_bytes.min(prev_window_len)
            } else {
                0
            };
            if keep > 0 {
                buf.copy_within(prev_window_len - keep..prev_window_len, 0);
            }

            let avail = chunk_size - keep;
            let read_len = (aligned_size - pos).min(avail as u64) as usize;
            let read_len = read_len - (read_len % 4);
            if read_len == 0 {
                break;
            }

            let file_read_pos = mapping.file_offset + pos;
            out_file.seek(SeekFrom::Start(file_read_pos))?;
            out_file.read_exact(&mut buf[keep..keep + read_len])?;

            // Rewrite PAC instructions only on the newly read slice (overlap bytes were already rewritten).
            let mut pac_changed = false;
            for word_bytes in buf[keep..keep + read_len].chunks_exact_mut(4) {
                let word = u32::from_le_bytes([
                    word_bytes[0],
                    word_bytes[1],
                    word_bytes[2],
                    word_bytes[3],
                ]);
                report.instructions_scanned += 1;
                let res = rewrite_instruction(word)?;
                if let Some(class) = res.pac_class {
                    word_bytes.copy_from_slice(&res.rewritten.to_le_bytes());
                    report.record_rewrite(class);
                    pac_changed = true;
                }
            }

            // Apply masked FIPS integrity bypass across the full window (including chunk-boundary overlap).
            let window_len = keep + read_len;
            let window_file_off = file_read_pos - keep as u64;
            let fips_sites = if options.fips_bypass {
                patch_fips_in_slice(&mut buf[..window_len], window_file_off, options.profile)
            } else {
                Vec::new()
            };

            let fips_changed = !fips_sites.is_empty();
            if fips_changed {
                report.fips_sites.extend(fips_sites);
            }

            if pac_changed || fips_changed {
                out_file.seek(SeekFrom::Start(window_file_off))?;
                out_file.write_all(&buf[..window_len])?;
                file_modified = true;
            }

            prev_window_len = window_len;
            pos += read_len as u64;
        }
    }

    // Phase 3: downgrade arm64e magic to arm64 and clear invalidated code signature size.
    if header.is_arm64e() {
        out_file.seek(SeekFrom::Start(0))?;
        out_file.write_all(&DYLD_MAGIC_ARM64)?;
        report.header_downgraded = true;
        file_modified = true;
    }

    if file_modified && header.code_signature_size > 0 {
        out_file.seek(SeekFrom::Start(0x30))?;
        out_file.write_all(&0u64.to_le_bytes())?;
    }

    out_file.flush()?;
    Ok(exec_bytes_scanned)
}

fn is_supported_arm64_dyld_magic(magic: &[u8; 16]) -> bool {
    *magic == DYLD_MAGIC_ARM64E
        || *magic == DYLD_MAGIC_ARM64E_ALT
        || *magic == DYLD_MAGIC_ARM64
        || *magic == DYLD_MAGIC_ARM64_ALT
}

fn append_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn read_cstr(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

#[inline]
fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

#[inline]
fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

/// Escapes a string for safe inclusion in a JSON string literal.
pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
