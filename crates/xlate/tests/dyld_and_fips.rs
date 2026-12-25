// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration and CLI tests for `dyld_shared_cache` streaming translation,
//! masked `corecrypto` FIPS `__TEXT_EXEC` bypass, and the standalone `arm-mac-xlate` CLI.
//!
//! All fixtures are minimal synthetic buffers generated in memory / temp directories at
//! test runtime — zero real Apple binaries are ever used or committed.

mod dyld_and_fips {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use xlate::dyld::{
        DYLD_MAGIC_ARM64, DYLD_MAGIC_ARM64E, DYLD_MAPPING_INFO_SIZE, DYLD_SUBCACHE_ARRAY_COUNT_POS,
        DYLD_SUBCACHE_ARRAY_OFFSET_POS, DYLD_SUBCACHE_ENTRY_V2_SIZE, DYLD_SUBCACHE_HEADER_MIN_SIZE,
        DyldTranslateOptions, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
        parse_dyld_header_from_file, translate_dyld_cache_file,
    };
    use xlate::error::XlateError;
    use xlate::fips::{FipsProfile, INSN_MOV_W0_ZERO, apply_fips_bypass};
    use xlate::isa::{INSN_NOP, INSN_RET, is_pac_instruction};
    use xlate::macho::{
        CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, LC_SEGMENT_64, MH_MAGIC_64,
        S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS,
    };

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("arm-mac-xlate-test-{label}-{pid}-{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct MappingSpec {
        address: u64,
        init_prot: u32,
        max_prot: u32,
        data: Vec<u8>,
    }

    /// Builds a minimal synthetic `dyld_v1   arm64e` (or custom magic) cache image in memory.
    fn build_synthetic_dyld_cache(
        magic: [u8; 16],
        mappings: &[MappingSpec],
        subcache_suffixes: &[&str],
        code_sig_size: u64,
    ) -> Vec<u8> {
        let mapping_offset = DYLD_SUBCACHE_HEADER_MIN_SIZE;
        let mappings_len = mappings.len() * DYLD_MAPPING_INFO_SIZE;
        let subcache_offset = mapping_offset + mappings_len;
        let subcaches_len = subcache_suffixes.len() * DYLD_SUBCACHE_ENTRY_V2_SIZE;

        // Align first mapping payload to 16 bytes after header + mappings + subcache entries.
        let mut cursor = (subcache_offset + subcaches_len + 15) & !15;
        let mut mapping_offsets = Vec::with_capacity(mappings.len());
        for m in mappings {
            cursor = (cursor + 15) & !15;
            mapping_offsets.push(cursor as u64);
            cursor += m.data.len();
        }

        let mut buf = vec![0u8; cursor];

        // Header
        buf[0..16].copy_from_slice(&magic);
        buf[0x10..0x14].copy_from_slice(&(mapping_offset as u32).to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&(mappings.len() as u32).to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&0x1_8000_0000u64.to_le_bytes()); // dyldBaseAddress
        buf[0x28..0x30].copy_from_slice(&(cursor as u64).to_le_bytes()); // codeSignatureOffset
        buf[0x30..0x38].copy_from_slice(&code_sig_size.to_le_bytes());
        if !subcache_suffixes.is_empty() {
            buf[DYLD_SUBCACHE_ARRAY_OFFSET_POS..DYLD_SUBCACHE_ARRAY_OFFSET_POS + 4]
                .copy_from_slice(&(subcache_offset as u32).to_le_bytes());
            buf[DYLD_SUBCACHE_ARRAY_COUNT_POS..DYLD_SUBCACHE_ARRAY_COUNT_POS + 4]
                .copy_from_slice(&(subcache_suffixes.len() as u32).to_le_bytes());
        }

        // Mapping info entries
        for (idx, m) in mappings.iter().enumerate() {
            let base = mapping_offset + idx * DYLD_MAPPING_INFO_SIZE;
            buf[base..base + 8].copy_from_slice(&m.address.to_le_bytes());
            buf[base + 8..base + 16].copy_from_slice(&(m.data.len() as u64).to_le_bytes());
            buf[base + 16..base + 24].copy_from_slice(&mapping_offsets[idx].to_le_bytes());
            buf[base + 24..base + 28].copy_from_slice(&m.max_prot.to_le_bytes());
            buf[base + 28..base + 32].copy_from_slice(&m.init_prot.to_le_bytes());
        }

        // Subcache entries (v2)
        for (idx, suffix) in subcache_suffixes.iter().enumerate() {
            let base = subcache_offset + idx * DYLD_SUBCACHE_ENTRY_V2_SIZE;
            buf[base] = (idx + 1) as u8; // deterministic synthetic UUID byte
            buf[base + 16..base + 24]
                .copy_from_slice(&(((idx + 1) as u64) * 0x1000_0000).to_le_bytes());
            let sbytes = suffix.as_bytes();
            let len = sbytes.len().min(31);
            buf[base + 24..base + 24 + len].copy_from_slice(&sbytes[..len]);
        }

        // Mapping payloads
        for (idx, m) in mappings.iter().enumerate() {
            let off = mapping_offsets[idx] as usize;
            buf[off..off + m.data.len()].copy_from_slice(&m.data);
        }

        buf
    }

    fn words_to_bytes(words: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(words.len() * 4);
        for &w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn bytes_to_words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect()
    }

    /// Clean-room synthetic FIPS Signature 1 (`corecrypto-fips-hmac-cbz-panic`) with customizable immediates.
    fn synthetic_fips_sig1(
        bl1_imm: u32,
        cbz_imm: u32,
        adrp_imm: u32,
        add_imm: u32,
        bl2_imm: u32,
    ) -> [u32; 5] {
        [
            0x9400_0000 | (bl1_imm & 0x03FF_FFFF),
            0x3400_0000 | ((cbz_imm & 0x0007_FFFF) << 5),
            0x9000_0000 | ((adrp_imm & 0x0007_FFFF) << 5),
            0x9100_0000 | ((add_imm & 0x0FFF) << 10),
            0x9400_0000 | (bl2_imm & 0x03FF_FFFF),
        ]
    }

    /// Clean-room synthetic FIPS Signature 2 (`corecrypto-fips-post-cmp-bne-ret`) with `RETAA` (pre-PAC).
    fn synthetic_fips_sig2_with_retaa(bl_imm: u32, bne_imm: u32) -> [u32; 5] {
        [
            0x9400_0000 | (bl_imm & 0x03FF_FFFF),
            0x7100_001F, // CMP W0, #0
            0x5400_0001 | ((bne_imm & 0x0007_FFFF) << 5),
            0x5280_0000, // MOV W0, #0
            0xD65F_0BFF, // RETAA (rewritten to RET by PAC pass before FIPS pass)
        ]
    }

    fn build_minimal_arm64e_macho(insns: &[u32]) -> Vec<u8> {
        let code = words_to_bytes(insns);
        let sizeofcmds = 72 + 80;
        let payload_off = (32 + sizeofcmds + 15) & !15;
        let mut out = Vec::with_capacity(payload_off + code.len());
        // mach_header_64
        out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        out.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        out.extend_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        out.extend_from_slice(&1u32.to_le_bytes()); // ncmds
        out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        // LC_SEGMENT_64
        out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        let mut segname = [0u8; 16];
        segname[..6].copy_from_slice(b"__TEXT");
        out.extend_from_slice(&segname);
        out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        out.extend_from_slice(&(code.len() as u64).to_le_bytes());
        out.extend_from_slice(&(payload_off as u64).to_le_bytes());
        out.extend_from_slice(&(code.len() as u64).to_le_bytes());
        out.extend_from_slice(&7u32.to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        // section_64
        let mut sectname = [0u8; 16];
        sectname[..6].copy_from_slice(b"__text");
        out.extend_from_slice(&sectname);
        out.extend_from_slice(&segname);
        out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        out.extend_from_slice(&(code.len() as u64).to_le_bytes());
        out.extend_from_slice(&(payload_off as u32).to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.resize(payload_off, 0);
        out.extend_from_slice(&code);
        out
    }

    #[test]
    fn test_synthetic_dyld_subcache_and_fips_patch() {
        let tmp = TempDir::new("subcache-fips");
        let in_main = tmp.path().join("synthetic_cache");
        let out_main = tmp.path().join("translated_cache");

        // Primary cache: executable mapping with PAC + non-PAC + data mapping (must stay untouched).
        let main_exec = vec![
            0xD503_237F, // PACIBSP
            0x9100_03FD, // MOV X29, SP (non-PAC)
            0xD63F_081F, // BLRAAZ X0
            0xD503_23FF, // AUTIBSP
            0xD65F_0FFF, // RETAB
        ];
        // Data mapping intentionally contains a PACIBSP bit pattern to verify non-exec mappings are untouched.
        let main_data = words_to_bytes(&[0xD503_237F, 0xCAFE_BABE]);

        let main_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[
                MappingSpec {
                    address: 0x1_8000_0000,
                    init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                    max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                    data: words_to_bytes(&main_exec),
                },
                MappingSpec {
                    address: 0x1_8100_0000,
                    init_prot: VM_PROT_READ | VM_PROT_WRITE,
                    max_prot: VM_PROT_READ | VM_PROT_WRITE,
                    data: main_data.clone(),
                },
            ],
            &[".01", ".02"],
            0x2000,
        );

        // Subcache .01: contains corecrypto FIPS Signature 1 + PAC instructions.
        let mut sc01_exec = vec![0xD503_233F]; // PACIASP
        sc01_exec.extend_from_slice(&synthetic_fips_sig1(0x123, 0x14, 0x42, 0x180, 0x456));
        sc01_exec.push(0xD65F_0BFF); // RETAA
        let sc01_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_9000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: words_to_bytes(&sc01_exec),
            }],
            &[],
            0,
        );

        // Subcache .02: contains FIPS Signature 2 (with RETAA -> RET) + LDRAA.
        let mut sc02_exec = vec![0xF820_0400]; // LDRAA X0, [X0]
        sc02_exec.extend_from_slice(&synthetic_fips_sig2_with_retaa(0x789, 0x10));
        let sc02_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_A000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: words_to_bytes(&sc02_exec),
            }],
            &[],
            0,
        );

        // Sibling .symbols subcache: read-only mapping (no executable code).
        let symbols_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_B000_0000,
                init_prot: VM_PROT_READ,
                max_prot: VM_PROT_READ,
                data: vec![0xAA; 64],
            }],
            &[],
            0,
        );

        fs::write(&in_main, &main_bytes).unwrap();
        fs::write(tmp.path().join("synthetic_cache.01"), &sc01_bytes).unwrap();
        fs::write(tmp.path().join("synthetic_cache.02"), &sc02_bytes).unwrap();
        fs::write(tmp.path().join("synthetic_cache.symbols"), &symbols_bytes).unwrap();

        let report = translate_dyld_cache_file(
            &in_main,
            &out_main,
            DyldTranslateOptions {
                chunk_size: 4096,
                profile: FipsProfile::Macos27_2_1,
                fips_bypass: true,
            },
        )
        .expect("dyld translation with FIPS bypass should succeed");

        println!(
            "dyld_report: subcaches={} exec_mappings={} pac_rewritten={} fips_sites_patched={}",
            report.subcaches_processed,
            report.executable_mappings,
            report.instructions_rewritten,
            report.fips_sites_patched
        );

        assert_eq!(report.subcaches_processed, 4);
        assert_eq!(report.subcache_names, vec![".01", ".02", ".symbols"]);
        assert_eq!(report.executable_mappings, 3);
        assert!(report.fips_sites_patched >= 2);
        assert_eq!(report.fips_sites.len(), 2);
        assert!(report.header_downgraded);
        assert!(report.instructions_rewritten >= 8);

        // Verify main output header downgraded & codeSignatureSize cleared.
        let mut out_main_file = fs::File::open(&out_main).unwrap();
        let out_hdr = parse_dyld_header_from_file(&mut out_main_file).unwrap();
        assert_eq!(out_hdr.magic, DYLD_MAGIC_ARM64);
        assert_eq!(out_hdr.code_signature_size, 0);

        // Verify main executable mapping has zero remaining PAC instructions and data mapping is untouched.
        let out_main_raw = fs::read(&out_main).unwrap();
        let m0 = out_hdr.mappings[0];
        let m0_words = bytes_to_words(
            &out_main_raw[m0.file_offset as usize..(m0.file_offset + m0.size) as usize],
        );
        assert!(m0_words.iter().all(|&w| !is_pac_instruction(w)));
        assert_eq!(m0_words[1], 0x9100_03FD); // non-PAC preserved

        let m1 = out_hdr.mappings[1];
        assert_eq!(
            &out_main_raw[m1.file_offset as usize..(m1.file_offset + m1.size) as usize],
            main_data.as_slice()
        );

        // Verify subcache .01 FIPS site 1 neutralized (BL -> MOV W0, #0 and panic BL -> NOP).
        let sc01_out_path = tmp.path().join("translated_cache.01");
        let mut sc01_file = fs::File::open(&sc01_out_path).unwrap();
        let sc01_hdr = parse_dyld_header_from_file(&mut sc01_file).unwrap();
        assert_eq!(sc01_hdr.magic, DYLD_MAGIC_ARM64);
        let sc01_raw = fs::read(&sc01_out_path).unwrap();
        let sc01_m = sc01_hdr.mappings[0];
        let sc01_words = bytes_to_words(
            &sc01_raw[sc01_m.file_offset as usize..(sc01_m.file_offset + sc01_m.size) as usize],
        );
        assert_eq!(sc01_words[0], INSN_NOP); // PACIASP -> NOP
        assert_eq!(sc01_words[1], INSN_MOV_W0_ZERO); // BL cc_cmp_safe -> MOV W0, #0
        assert_eq!(sc01_words[5], INSN_NOP); // BL fips_abort -> NOP
        assert_eq!(sc01_words[6], INSN_RET); // RETAA -> RET

        // Verify subcache .02 FIPS site 2 neutralized (BL -> MOV W0, #0, B.NE -> NOP, RETAA -> RET).
        let sc02_out_path = tmp.path().join("translated_cache.02");
        let mut sc02_file = fs::File::open(&sc02_out_path).unwrap();
        let sc02_hdr = parse_dyld_header_from_file(&mut sc02_file).unwrap();
        let sc02_raw = fs::read(&sc02_out_path).unwrap();
        let sc02_m = sc02_hdr.mappings[0];
        let sc02_words = bytes_to_words(
            &sc02_raw[sc02_m.file_offset as usize..(sc02_m.file_offset + sc02_m.size) as usize],
        );
        assert!(sc02_words.iter().all(|&w| !is_pac_instruction(w)));
        assert_eq!(sc02_words[1], INSN_MOV_W0_ZERO);
        assert_eq!(sc02_words[3], INSN_NOP);
        assert_eq!(sc02_words[5], INSN_RET);

        // Verify .symbols subcache was copied and header downgraded cleanly.
        let sym_out_path = tmp.path().join("translated_cache.symbols");
        assert!(sym_out_path.exists());
    }

    #[test]
    fn test_fips_pattern_not_found_on_signatureless_binary() {
        // 1. Direct buffer check on synthetic instructions lacking any FIPS signature.
        let mut benign = words_to_bytes(&[
            0xD503_201F, // NOP
            0x9100_03FD, // MOV X29, SP
            0xAA00_03E1, // MOV X1, X0
            0xD65F_03C0, // RET
        ]);
        let err = apply_fips_bypass(&mut benign, 0, FipsProfile::Macos27_2_1)
            .expect_err("must fail with FipsPatternNotFound when signature is absent");
        assert!(
            matches!(err, XlateError::FipsPatternNotFound { ref profile, bytes_scanned: 16 } if profile == "macos-27.2.1"),
            "unexpected error: {err:?}"
        );

        // 2. Full dyld_shared_cache translation with fips_bypass enabled on signatureless cache.
        let tmp = TempDir::new("fips-missing");
        let in_cache = tmp.path().join("no_fips_cache");
        let out_cache = tmp.path().join("no_fips_out");
        let bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_8000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: benign,
            }],
            &[],
            0,
        );
        fs::write(&in_cache, &bytes).unwrap();

        let err = translate_dyld_cache_file(
            &in_cache,
            &out_cache,
            DyldTranslateOptions {
                chunk_size: 4096,
                profile: FipsProfile::Auto,
                fips_bypass: true,
            },
        )
        .expect_err("must return FipsPatternNotFound");
        assert!(
            matches!(err, XlateError::FipsPatternNotFound { ref profile, .. } if profile == "auto"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn test_fips_unsupported_profile_rejected() {
        let err = FipsProfile::parse("macos-15.0").expect_err("unsupported profile must fail");
        assert!(matches!(err, XlateError::UnsupportedProfile(ref p) if p == "macos-15.0"));
        assert_eq!(
            FipsProfile::parse("macos-27.2.1").unwrap(),
            FipsProfile::Macos27_2_1
        );
        assert_eq!(FipsProfile::parse("AUTO").unwrap(), FipsProfile::Auto);
    }

    #[test]
    fn test_fips_masked_pattern_matches_varied_branch_offsets() {
        // Place signature 1 at arbitrary non-zero offset with completely different branch/page immediates.
        let mut insns = vec![INSN_NOP; 37];
        insns.extend_from_slice(&synthetic_fips_sig1(
            0x001F_AAAA,
            0x0002_1234,
            0x0001_0005,
            0xFFF,
            0x0003_3333,
        ));
        insns.extend_from_slice(&[INSN_NOP; 11]);
        let mut buf = words_to_bytes(&insns);

        let sites = apply_fips_bypass(&mut buf, 0x4000, FipsProfile::Auto).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].offset, 0x4000 + (37 * 4) as u64);
        assert_eq!(sites[0].profile, "macos-27.2.1");
        assert_eq!(sites[0].matched_bytes.len(), 20);
        assert_eq!(sites[0].patched_bytes.len(), 20);
    }

    #[test]
    fn test_dyld_missing_subcache_returns_subcache_missing() {
        let tmp = TempDir::new("missing-subcache");
        let in_main = tmp.path().join("cache_main");
        let out_main = tmp.path().join("cache_out");

        let main_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_8000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: words_to_bytes(&[INSN_NOP; 4]),
            }],
            &[".01"],
            0,
        );
        fs::write(&in_main, &main_bytes).unwrap();

        let err = translate_dyld_cache_file(&in_main, &out_main, DyldTranslateOptions::default())
            .expect_err("missing .01 subcache must fail");
        assert!(matches!(err, XlateError::SubcacheMissing { .. }));
    }

    #[test]
    fn test_dyld_streaming_memory_bound_and_chunk_boundary_fips() {
        let tmp = TempDir::new("streaming-bound");
        let in_cache = tmp.path().join("large_synthetic_cache");
        let out_cache = tmp.path().join("large_synthetic_out");

        // Build a 256 KiB executable mapping (65,536 instructions) and stream with a 4 KiB buffer.
        // Place a 5-instruction FIPS signature straddling the exact 4096-byte chunk boundary
        // (word index 1022..1027 -> byte offset 4088..4108 inside the mapping!).
        let total_words = 65_536usize;
        let mut insns = vec![0xD503_237F; total_words]; // PACIBSP repeated
        let boundary_sig = synthetic_fips_sig1(0x55, 0x08, 0x10, 0x20, 0x99);
        insns[1022..1027].copy_from_slice(&boundary_sig);

        let cache_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_8000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: words_to_bytes(&insns),
            }],
            &[],
            0,
        );
        fs::write(&in_cache, &cache_bytes).unwrap();

        let report = translate_dyld_cache_file(
            &in_cache,
            &out_cache,
            DyldTranslateOptions {
                chunk_size: 4096,
                profile: FipsProfile::Macos27_2_1,
                fips_bypass: true,
            },
        )
        .expect("streaming translation across chunk boundary should succeed");

        assert!(
            report.peak_chunk_bytes <= 4096,
            "streaming buffer exceeded 4 KiB bound: {}",
            report.peak_chunk_bytes
        );
        assert!(report.bytes_streamed >= (total_words * 4) as u64);
        assert_eq!(report.instructions_scanned, total_words as u64);
        assert_eq!(report.instructions_rewritten, (total_words - 5) as u64);
        assert_eq!(report.fips_sites_patched, 1);

        // Confirm the chunk-boundary FIPS site was patched in the output file.
        let mut out_f = fs::File::open(&out_cache).unwrap();
        let hdr = parse_dyld_header_from_file(&mut out_f).unwrap();
        let raw = fs::read(&out_cache).unwrap();
        let m = hdr.mappings[0];
        let out_words =
            bytes_to_words(&raw[m.file_offset as usize..(m.file_offset + m.size) as usize]);
        assert_eq!(out_words[1022], INSN_MOV_W0_ZERO);
        assert_eq!(out_words[1026], INSN_NOP);
        assert!(out_words.iter().all(|&w| !is_pac_instruction(w)));
    }

    #[test]
    fn test_dyld_malformed_headers_rejected() {
        let tmp = TempDir::new("malformed-dyld");

        // 1. Unsupported x86_64 dyld magic
        let bad_magic_path = tmp.path().join("x86_cache");
        let bad_bytes = build_synthetic_dyld_cache(*b"dyld_v1  x86_64\0", &[], &[], 0);
        fs::write(&bad_magic_path, &bad_bytes).unwrap();
        let mut f = fs::File::open(&bad_magic_path).unwrap();
        assert!(matches!(
            parse_dyld_header_from_file(&mut f),
            Err(XlateError::MalformedDyldCache(_))
        ));

        // 2. Truncated file
        let trunc_path = tmp.path().join("trunc_cache");
        fs::write(&trunc_path, b"dyld_v1   arm64e").unwrap();
        let mut f = fs::File::open(&trunc_path).unwrap();
        assert!(matches!(
            parse_dyld_header_from_file(&mut f),
            Err(XlateError::MalformedDyldCache(_))
        ));
    }

    #[test]
    fn test_cli_dyld_and_macho_json_audit_report() {
        let bin = env!("CARGO_BIN_EXE_arm-mac-xlate");

        // 1. --help exits 0
        let help_out = Command::new(bin)
            .arg("--help")
            .output()
            .expect("run --help");
        assert!(help_out.status.success());
        let stdout = String::from_utf8_lossy(&help_out.stdout);
        assert!(stdout.contains("--input"));
        assert!(stdout.contains("--output"));
        assert!(stdout.contains("--fips-bypass"));

        let tmp = TempDir::new("cli-roundtrip");

        // 2. dyld_shared_cache CLI + --fips-bypass + --report JSON
        let dyld_in = tmp.path().join("cli_cache");
        let dyld_out = tmp.path().join("cli_cache_out");
        let dyld_report = tmp.path().join("dyld_report.json");

        let mut exec = vec![0xD503_237F]; // PACIBSP
        exec.extend_from_slice(&synthetic_fips_sig1(0x10, 0x08, 0x04, 0x10, 0x20));
        let main_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_8000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: words_to_bytes(&exec),
            }],
            &[".01"],
            0,
        );
        let sc01_bytes = build_synthetic_dyld_cache(
            DYLD_MAGIC_ARM64E,
            &[MappingSpec {
                address: 0x1_9000_0000,
                init_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                max_prot: VM_PROT_READ | VM_PROT_EXECUTE,
                data: words_to_bytes(&[0xD65F_0BFF]), // RETAA
            }],
            &[],
            0,
        );
        fs::write(&dyld_in, &main_bytes).unwrap();
        fs::write(tmp.path().join("cli_cache.01"), &sc01_bytes).unwrap();

        let status = Command::new(bin)
            .args([
                "--input",
                dyld_in.to_str().unwrap(),
                "--output",
                dyld_out.to_str().unwrap(),
                "--profile",
                "macos-27.2.1",
                "--fips-bypass",
                "--report",
                dyld_report.to_str().unwrap(),
            ])
            .output()
            .expect("run arm-mac-xlate on dyld cache");
        assert!(
            status.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let json = fs::read_to_string(&dyld_report).unwrap();
        assert!(json.contains("\"format\": \"dyld_shared_cache\""));
        assert!(json.contains("\"subcaches_processed\": 2"));
        assert!(json.contains("\"fips_sites_patched\": 1"));
        assert!(json.contains("\"profile\": \"macos-27.2.1\""));

        // 3. Mach-O CLI auto-detection + --report JSON
        let macho_in = tmp.path().join("cli_macho.bin");
        let macho_out = tmp.path().join("cli_macho_out.bin");
        let macho_report = tmp.path().join("macho_report.json");
        let macho_bytes = build_minimal_arm64e_macho(&[0xD503_237F, 0xD65F_0FFF]);
        fs::write(&macho_in, &macho_bytes).unwrap();

        let status = Command::new(bin)
            .args([
                "--input",
                macho_in.to_str().unwrap(),
                "--output",
                macho_out.to_str().unwrap(),
                "--report",
                macho_report.to_str().unwrap(),
            ])
            .output()
            .expect("run arm-mac-xlate on Mach-O");
        assert!(
            status.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&status.stderr)
        );
        let out_macho = fs::read(&macho_out).unwrap();
        let out_subtype = u32::from_le_bytes(out_macho[8..12].try_into().unwrap());
        assert_eq!(out_subtype, CPU_SUBTYPE_ARM64_ALL);
        let mjson = fs::read_to_string(&macho_report).unwrap();
        assert!(mjson.contains("\"format\": \"mach-o\""));
        assert!(mjson.contains("\"instructions_rewritten\": 2"));
        assert!(mjson.contains("\"subtype_downgraded\": true"));

        // 4. Invalid CLI invocation exits non-zero
        let bad_out = Command::new(bin)
            .args([
                "--profile",
                "unknown-profile",
                "--input",
                "a",
                "--output",
                "b",
            ])
            .output()
            .expect("run invalid profile");
        assert!(!bad_out.status.success());
    }
}
