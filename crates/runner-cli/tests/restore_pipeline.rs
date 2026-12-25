// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for the Linux-native IPSW restore pipeline (`restore.rs`).

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use runner_cli::import::{DiskFormat, HostXlatePolicy, validate_ecid};
use runner_cli::restore::{RestoreError, RestoreRequest, XlateMode, restore_ipsw};
use xlate::macho::{
    CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, LC_SEGMENT_64, MH_MAGIC_64, S_ATTR_PURE_INSTRUCTIONS,
    S_ATTR_SOME_INSTRUCTIONS,
};
use xlate::dyld::VM_PROT_READ;
use xlate::{DYLD_MAGIC_ARM64E, VM_PROT_EXECUTE};

/// Valid synthetic OpenSSH `ssh-ed25519` public key (not a real user key).
const TEST_ED25519_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl builder@arm-mac-kvm";

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/amk-t11-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        fn make_writable(p: &Path) {
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.is_dir() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
                    if let Ok(entries) = fs::read_dir(p) {
                        for entry in entries.flatten() {
                            make_writable(&entry.path());
                        }
                    }
                } else if meta.is_file() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
                }
            }
        }
        make_writable(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Builds a valid uncompressed (Stored, method 0) ZIP archive in pure `std` Rust.
fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for &(name, data) in entries {
        let local_offset = out.len() as u32;
        let name_bytes = name.as_bytes();
        let crc = crc32(data);
        let size = data.len() as u32;

        // Local file header (30 bytes + name)
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]); // signature
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // compression method = 0 (stored)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes()); // crc32
        out.extend_from_slice(&size.to_le_bytes()); // compressed size
        out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // name len
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory file header (46 bytes + name)
        central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]); // signature
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // compression method = 0
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes()); // crc32
        central_dir.extend_from_slice(&size.to_le_bytes()); // compressed size
        central_dir.extend_from_slice(&size.to_le_bytes()); // uncompressed size
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes()); // name len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes()); // local header offset
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]); // signature
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&count.to_le_bytes()); // entries on disk
    out.extend_from_slice(&count.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes()); // central dir size
    out.extend_from_slice(&cd_offset.to_le_bytes()); // central dir offset
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Builds a minimal valid synthetic thin ARM64e Mach-O binary in memory.
fn build_synthetic_arm64e_macho(insns: &[u32]) -> Vec<u8> {
    let mut text = Vec::with_capacity(insns.len() * 4);
    for &w in insns {
        text.extend_from_slice(&w.to_le_bytes());
    }
    let sizeofcmds: u32 = 72 + 80; // 1 LC_SEGMENT_64 + 1 section_64
    let text_off: u32 = (32 + sizeofcmds + 15) & !15;
    let mut out = Vec::with_capacity(text_off as usize + text.len());

    // mach_header_64 (32 bytes)
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    out.extend_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    out.extend_from_slice(&1u32.to_le_bytes()); // ncmds
    out.extend_from_slice(&sizeofcmds.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // LC_SEGMENT_64 (72 bytes)
    out.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out.extend_from_slice(&sizeofcmds.to_le_bytes());
    out.extend_from_slice(&pad16("__TEXT"));
    out.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    out.extend_from_slice(&(text.len() as u64).to_le_bytes()); // vmsize
    out.extend_from_slice(&u64::from(text_off).to_le_bytes()); // fileoff
    out.extend_from_slice(&(text.len() as u64).to_le_bytes()); // filesize
    out.extend_from_slice(&7u32.to_le_bytes()); // maxprot
    out.extend_from_slice(&5u32.to_le_bytes()); // initprot
    out.extend_from_slice(&1u32.to_le_bytes()); // nsects
    out.extend_from_slice(&0u32.to_le_bytes()); // flags

    // section_64 (80 bytes)
    out.extend_from_slice(&pad16("__text"));
    out.extend_from_slice(&pad16("__TEXT"));
    out.extend_from_slice(&(0x1_0000_0000u64 + u64::from(text_off)).to_le_bytes()); // addr
    out.extend_from_slice(&(text.len() as u64).to_le_bytes()); // size
    out.extend_from_slice(&text_off.to_le_bytes()); // offset
    out.extend_from_slice(&2u32.to_le_bytes()); // align
    out.extend_from_slice(&0u32.to_le_bytes()); // reloff
    out.extend_from_slice(&0u32.to_le_bytes()); // nreloc
    out.extend_from_slice(&(S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved1
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved2
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved3

    out.resize(text_off as usize, 0);
    out.extend_from_slice(&text);
    out
}

/// Builds a minimal valid synthetic `dyld_v1   arm64e` shared cache in memory.
fn build_synthetic_dyld_cache(insns: &[u32]) -> Vec<u8> {
    let mapping_offset: u32 = 0x180;
    let exec_offset: u64 = 0x200;
    let exec_size: u64 = (insns.len() * 4) as u64;
    let total_len = (exec_offset + exec_size) as usize;

    let mut out = vec![0u8; total_len];
    out[0..16].copy_from_slice(&DYLD_MAGIC_ARM64E);
    out[16..20].copy_from_slice(&mapping_offset.to_le_bytes()); // mappingOffset
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // mappingCount
    out[48..56].copy_from_slice(&0x1_8000_0000u64.to_le_bytes()); // dyldBaseAddress

    // dyld_cache_mapping_info (32 bytes at mapping_offset)
    let m = mapping_offset as usize;
    out[m..m + 8].copy_from_slice(&0x1_8000_0000u64.to_le_bytes()); // address
    out[m + 8..m + 16].copy_from_slice(&exec_size.to_le_bytes()); // size
    out[m + 16..m + 24].copy_from_slice(&exec_offset.to_le_bytes()); // fileOffset
    out[m + 24..m + 28].copy_from_slice(&(VM_PROT_READ | VM_PROT_EXECUTE).to_le_bytes()); // maxProt
    out[m + 28..m + 32].copy_from_slice(&(VM_PROT_READ | VM_PROT_EXECUTE).to_le_bytes()); // initProt

    // Executable instruction payload
    for (idx, &w) in insns.iter().enumerate() {
        let p = exec_offset as usize + idx * 4;
        out[p..p + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn pad16(name: &str) -> [u8; 16] {
    let mut buf = [0u8; 16];
    let bytes = name.as_bytes();
    let len = bytes.len().min(16);
    buf[..len].copy_from_slice(&bytes[..len]);
    buf
}

fn synthetic_build_manifest_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>ManifestVersion</key>
    <integer>2</integer>
    <key>ProductBuildVersion</key>
    <string>27B101</string>
    <key>ProductVersion</key>
    <string>27.2.1</string>
</dict>
</plist>
"#
}

fn write_executable_script(path: &Path, contents: &str) {
    let mut file = File::create(path).expect("create mock script");
    file.write_all(contents.as_bytes())
        .expect("write mock script");
    drop(file);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod +x mock script");
}

#[test]
fn test_restore_pipeline_happy_with_xlate_and_ssh() {
    let tmp = TempDirGuard::new("happy");
    let ipsw_path = tmp.path().join("macos-27.2.1-synth.ipsw");
    let pubkey_path = tmp.path().join("builder.pub");
    let sock_path = tmp.path().join("console.sock");
    let mock_reims = tmp.path().join("mock-reims-restore.sh");
    let state_dir = tmp.path().join("state");

    // 1. Build minimal synthetic IPSW ZIP with BuildManifest.plist + arm64e Mach-O + arm64e dyld cache.
    let macho_bytes = build_synthetic_arm64e_macho(&[
        0xD503_237F, // PACIBSP
        0xD503_23FF, // AUTIBSP
        0xD65F_0FFF, // RETAB
    ]);
    let dyld_bytes = build_synthetic_dyld_cache(&[
        0xDAC1_0000, // PACIA X0, X0
        0xD65F_0FFF, // RETAB
    ]);
    let zip_bytes = build_stored_zip(&[
        (
            "BuildManifest.plist",
            synthetic_build_manifest_plist().as_bytes(),
        ),
        ("bin/launchd_synth", &macho_bytes),
        ("System/Library/dyld/dyld_shared_cache_arm64e", &dyld_bytes),
    ]);
    fs::write(&ipsw_path, &zip_bytes).expect("write synthetic IPSW");
    fs::write(&pubkey_path, format!("{TEST_ED25519_PUBKEY}\n")).expect("write ssh pubkey");

    // 2. Create mock external `reims-restore` subprocess that verifies pre-seal xlate ran FIRST.
    write_executable_script(
        &mock_reims,
        r#"#!/usr/bin/env bash
set -euo pipefail

IPSW=""
ROOT_PAYLOAD=""
OUTPUT_DISK=""
OUTPUT_AUX=""
ECID=""
OFFLINE_LOCAL_POLICY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ipsw) IPSW="$2"; shift 2 ;;
    --root-payload) ROOT_PAYLOAD="$2"; shift 2 ;;
    --output-disk) OUTPUT_DISK="$2"; shift 2 ;;
    --output-aux) OUTPUT_AUX="$2"; shift 2 ;;
    --ecid) ECID="$2"; shift 2 ;;
    --offline-local-policy) OFFLINE_LOCAL_POLICY=1; shift ;;
    *) echo "unexpected arg: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$IPSW" ]] || { echo "missing --ipsw" >&2; exit 2; }
[[ -d "$ROOT_PAYLOAD" ]] || { echo "missing --root-payload dir" >&2; exit 2; }
[[ -n "$OUTPUT_DISK" ]] || { echo "missing --output-disk" >&2; exit 2; }
[[ -n "$OUTPUT_AUX" ]] || { echo "missing --output-aux" >&2; exit 2; }
[[ -n "$ECID" ]] || { echo "missing --ecid" >&2; exit 2; }
[[ "$OFFLINE_LOCAL_POLICY" -eq 1 ]] || { echo "missing --offline-local-policy" >&2; exit 2; }

# Verify pre-seal xlate already downgraded both the dyld_shared_cache and the Mach-O!
python3 - "$ROOT_PAYLOAD" "$OUTPUT_DISK" "$OUTPUT_AUX" "$ECID" <<'PY'
import os, struct, sys

root_payload, out_disk, out_aux, ecid = sys.argv[1:5]

dyld_path = os.path.join(root_payload, "System/Library/dyld/dyld_shared_cache_arm64e")
with open(dyld_path, "rb") as fh:
    dyld_magic = fh.read(16)
assert dyld_magic == b"dyld_v1   arm64\x00", f"dyld cache not pre-translated: {dyld_magic!r}"

macho_path = os.path.join(root_payload, "bin/launchd_synth")
with open(macho_path, "rb") as fh:
    macho_hdr = fh.read(16)
magic, cputype, cpusubtype, _ = struct.unpack("<IIII", macho_hdr)
assert magic == 0xFEEDFACF, f"unexpected macho magic: {magic:#x}"
assert cpusubtype == 0, f"macho subtype not downgraded from arm64e: {cpusubtype}"

# Emit valid synthetic QCOW2 v3 disk image (104 bytes) + non-empty synthetic aux.img
qcow2 = bytearray(104)
qcow2[0:4] = b"QFI\xfb"
struct.pack_into(">I", qcow2, 4, 3)
with open(out_disk, "wb") as fh:
    fh.write(qcow2)

aux = bytearray(4096)
aux[0:8] = b"AMKVAUX1"
aux[16:16+len(ecid)] = ecid.encode("ascii")
with open(out_aux, "wb") as fh:
    fh.write(aux)
PY
"#,
    );

    // 3. Spawn mock PL011 single-user serial responder on UnixListener.
    let listener = UnixListener::bind(&sock_path).expect("bind mock PL011 socket");
    let responder = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept PL011 connection");
        let mut writer = stream.try_clone().expect("clone PL011 stream");
        let mut reader = BufReader::new(stream);

        writer
            .write_all(b"Singleuser boot\r\n:/ root# ")
            .expect("send initial prompt");
        writer.flush().expect("flush initial prompt");

        let mut received = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read command");
            if n == 0 {
                break;
            }
            let cmd = line.trim().to_string();
            received.push(cmd.clone());
            if cmd.contains("halt") {
                writer
                    .write_all(b"System halted.\r\n")
                    .expect("send halt response");
                writer.flush().expect("flush halt response");
                break;
            }
            writer
                .write_all(b"ok\r\n:/ root# ")
                .expect("send prompt ack");
            writer.flush().expect("flush prompt ack");
        }
        received
    });

    // 4. Execute full restore pipeline.
    let req = RestoreRequest {
        ipsw_path,
        name: "macos-27.2.1-restored".to_string(),
        xlate_mode: XlateMode::Auto,
        host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
        ssh_pubkey_path: Some(pubkey_path),
        state_dir: state_dir.clone(),
        reims_restore_bin: mock_reims,
        pl011_socket_path: Some(sock_path),
        provision_timeout: Some(Duration::from_secs(5)),
    };

    let res = restore_ipsw(&req).expect("restore pipeline should succeed");
    let received_cmds = responder.join().expect("join mock PL011 responder");

    // 5. Verify pre-seal xlate telemetry.
    assert_eq!(res.xlate_summary.dyld_caches_translated, 1);
    assert_eq!(res.xlate_summary.machos_translated, 1);
    assert!(
        res.xlate_summary.instructions_rewritten >= 5,
        "expected >= 5 PAC instructions rewritten, got {}",
        res.xlate_summary.instructions_rewritten
    );

    // 6. Verify PL011 single-user SSH bootstrap completed.
    assert_eq!(received_cmds.len(), 7);
    let transcript = res
        .provision_transcript
        .as_ref()
        .expect("provision transcript must be present");
    assert!(transcript.halted);
    assert!(transcript.raw_log.contains(TEST_ED25519_PUBKEY));

    // 7. Verify read-only (0444) base image artifacts and deterministic metadata.json.
    assert_eq!(res.image_dir, state_dir.join("images/macos-27.2.1-restored"));
    assert_eq!(res.metadata.image_name, "macos-27.2.1-restored");
    assert_eq!(res.metadata.build_id, "27B101");
    assert_eq!(res.metadata.product_version, "27.2.1");
    assert_eq!(res.metadata.disk_format, DiskFormat::Qcow2);
    assert!(res.metadata.xlate_applied);
    assert!(res.metadata.ssv_bypass);
    assert!(res.metadata.ssh_provisioned);
    assert_eq!(res.metadata.source, "ipsw-restore");

    // Verify synthetic non-Apple 64-bit hex ECID.
    let canonical_ecid = validate_ecid(&res.metadata.ecid).expect("valid 64-bit hex ECID");
    assert_eq!(canonical_ecid, res.metadata.ecid);
    let ecid_val =
        u64::from_str_radix(res.metadata.ecid.trim_start_matches("0x"), 16).expect("parse hex");
    assert!(
        (0x8000_0000_0000_0000..=0xBFFF_FFFF_FFFF_FFFF).contains(&ecid_val),
        "ECID must be in synthetic non-Apple range, got {}",
        res.metadata.ecid
    );

    for path in [
        &res.disk_path,
        &res.aux_path,
        &res.metadata_path,
        res.ssh_pubkey_path.as_ref().expect("ssh pubkey saved"),
    ] {
        let mode = fs::metadata(path)
            .expect("stat base artifact")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode,
            0o444,
            "base artifact '{}' must be read-only 0444",
            path.display()
        );
    }

    let meta_json = fs::read_to_string(&res.metadata_path).expect("read metadata.json");
    assert!(meta_json.contains("\"image_name\": \"macos-27.2.1-restored\""));
    assert!(meta_json.contains("\"build_id\": \"27B101\""));
    assert!(meta_json.contains("\"product_version\": \"27.2.1\""));
    assert!(meta_json.contains("\"xlate_applied\": true"));
    assert!(meta_json.contains("\"ssv_bypass\": true"));
    assert!(meta_json.contains("\"ssh_provisioned\": true"));
    assert!(meta_json.contains("\"source\": \"ipsw-restore\""));

    // Verify staging directory has zero leftover workspaces.
    let staging_entries: Vec<_> = fs::read_dir(state_dir.join(".staging"))
        .expect("read .staging")
        .collect();
    assert!(
        staging_entries.is_empty(),
        "staging dir must be clean after atomic commit"
    );
}

#[test]
fn test_restore_pipeline_atomic_rollback_on_reims_failure() {
    let tmp = TempDirGuard::new("rollback");
    let ipsw_path = tmp.path().join("macos-27.2.1-synth.ipsw");
    let mock_reims = tmp.path().join("mock-reims-fail.sh");
    let state_dir = tmp.path().join("state");

    let zip_bytes = build_stored_zip(&[(
        "BuildManifest.plist",
        synthetic_build_manifest_plist().as_bytes(),
    )]);
    fs::write(&ipsw_path, &zip_bytes).expect("write synthetic IPSW");

    // Mock reims-restore writes a partial corrupt disk then exits with code 1.
    write_executable_script(
        &mock_reims,
        r#"#!/usr/bin/env bash
set -euo pipefail
OUTPUT_DISK=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-disk) OUTPUT_DISK="$2"; shift 2 ;;
    --offline-local-policy) shift ;;
    *) shift 2 ;;
  esac
done
echo "partial-corrupt-bytes" > "$OUTPUT_DISK"
echo "simulated reims-restore failure: disk seal aborted" >&2
exit 1
"#,
    );

    let req = RestoreRequest {
        ipsw_path,
        name: "should-rollback".to_string(),
        xlate_mode: XlateMode::Force,
        host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
        ssh_pubkey_path: None,
        state_dir: state_dir.clone(),
        reims_restore_bin: mock_reims,
        pl011_socket_path: None,
        provision_timeout: None,
    };

    let err = restore_ipsw(&req).expect_err("restore must fail when reims-restore exits 1");
    match err {
        RestoreError::ReimsRestoreFailed {
            exit_code, detail, ..
        } => {
            assert_eq!(exit_code, Some(1));
            assert!(
                detail.contains("simulated reims-restore failure"),
                "unexpected detail: {detail}"
            );
        }
        other => panic!("expected ReimsRestoreFailed, got: {other:?}"),
    }

    // Assert ZERO partial image directory exists under <state_dir>/images/<name>/
    assert!(
        !state_dir.join("images/should-rollback").exists(),
        "partial image directory must not exist after rollback"
    );

    // Assert staging directory is completely cleaned up by RAII drop guard.
    let staging_dir = state_dir.join(".staging");
    if staging_dir.exists() {
        let entries: Vec<_> = fs::read_dir(&staging_dir)
            .expect("read .staging")
            .collect();
        assert!(
            entries.is_empty(),
            "staging workspace must be completely removed on rollback"
        );
    }
}

#[test]
fn test_restore_pipeline_rejects_corrupt_non_zip_ipsw() {
    let tmp = TempDirGuard::new("corrupt-zip");
    let bad_ipsw = tmp.path().join("corrupt.ipsw");
    let state_dir = tmp.path().join("state");
    fs::write(&bad_ipsw, b"NOT_A_ZIP_ARCHIVE_AT_ALL_0123456789").expect("write bad ipsw");

    let req = RestoreRequest {
        ipsw_path: bad_ipsw,
        name: "bad-zip-image".to_string(),
        xlate_mode: XlateMode::Auto,
        host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
        ssh_pubkey_path: None,
        state_dir: state_dir.clone(),
        reims_restore_bin: PathBuf::from("/bin/false"),
        pl011_socket_path: None,
        provision_timeout: None,
    };

    let err = restore_ipsw(&req).expect_err("corrupt non-ZIP IPSW must be rejected");
    assert!(
        matches!(err, RestoreError::InvalidIpsw { .. }),
        "expected InvalidIpsw, got: {err:?}"
    );
    assert!(!state_dir.join("images/bad-zip-image").exists());
}

#[test]
fn test_restore_pipeline_rejects_missing_build_manifest() {
    let tmp = TempDirGuard::new("missing-manifest");
    let ipsw_path = tmp.path().join("no-manifest.ipsw");
    let state_dir = tmp.path().join("state");

    let zip_bytes = build_stored_zip(&[("README.txt", b"no build manifest here")]);
    fs::write(&ipsw_path, &zip_bytes).expect("write zip without manifest");

    let req = RestoreRequest {
        ipsw_path,
        name: "missing-manifest-image".to_string(),
        xlate_mode: XlateMode::Auto,
        host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
        ssh_pubkey_path: None,
        state_dir: state_dir.clone(),
        reims_restore_bin: PathBuf::from("/bin/false"),
        pl011_socket_path: None,
        provision_timeout: None,
    };

    let err = restore_ipsw(&req).expect_err("IPSW missing BuildManifest.plist must be rejected");
    assert!(
        matches!(err, RestoreError::MissingBuildManifest(_)),
        "expected MissingBuildManifest, got: {err:?}"
    );
    assert!(!state_dir.join("images/missing-manifest-image").exists());
}

#[test]
fn test_restore_pipeline_xlate_off_and_synthetic_aux_fallback() {
    let tmp = TempDirGuard::new("xlate-off");
    let ipsw_path = tmp.path().join("macos-27.2.1-synth.ipsw");
    let mock_reims = tmp.path().join("mock-reims-noaux.sh");
    let state_dir = tmp.path().join("state");

    let macho_bytes = build_synthetic_arm64e_macho(&[0xD503_237F, 0xD65F_0FFF]);
    let zip_bytes = build_stored_zip(&[
        (
            "BuildManifest.plist",
            synthetic_build_manifest_plist().as_bytes(),
        ),
        ("bin/launchd_synth", &macho_bytes),
    ]);
    fs::write(&ipsw_path, &zip_bytes).expect("write synthetic IPSW");

    // Mock reims-restore verifies payload was NOT translated when --xlate off,
    // writes QCOW2 disk, and intentionally omits aux.img to test synthetic aux fallback.
    write_executable_script(
        &mock_reims,
        r#"#!/usr/bin/env bash
set -euo pipefail
ROOT_PAYLOAD=""
OUTPUT_DISK=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root-payload) ROOT_PAYLOAD="$2"; shift 2 ;;
    --output-disk) OUTPUT_DISK="$2"; shift 2 ;;
    --offline-local-policy) shift ;;
    *) shift 2 ;;
  esac
done

python3 - "$ROOT_PAYLOAD" "$OUTPUT_DISK" <<'PY'
import os, struct, sys
root_payload, out_disk = sys.argv[1:3]
with open(os.path.join(root_payload, "bin/launchd_synth"), "rb") as fh:
    _, _, cpusubtype, _ = struct.unpack("<IIII", fh.read(16))
assert cpusubtype == 2, f"expected untranslated arm64e subtype=2, got {cpusubtype}"

qcow2 = bytearray(104)
qcow2[0:4] = b"QFI\xfb"
struct.pack_into(">I", qcow2, 4, 3)
with open(out_disk, "wb") as fh:
    fh.write(qcow2)
PY
"#,
    );

    let req = RestoreRequest {
        ipsw_path,
        name: "macos-native-noxlate".to_string(),
        xlate_mode: XlateMode::Off,
        host_xlate_policy: HostXlatePolicy::AppleSiliconNative,
        ssh_pubkey_path: None,
        state_dir,
        reims_restore_bin: mock_reims,
        pl011_socket_path: None,
        provision_timeout: None,
    };

    let res = restore_ipsw(&req).expect("xlate-off restore should succeed");
    assert!(!res.metadata.xlate_applied);
    assert!(!res.metadata.ssv_bypass);
    assert!(!res.metadata.ssh_provisioned);
    assert_eq!(res.xlate_summary.machos_translated, 0);
    assert_eq!(res.xlate_summary.dyld_caches_translated, 0);

    // Synthetic aux.img fallback should have been generated with AMKVAUX1 header.
    let aux_bytes = fs::read(&res.aux_path).expect("read synthetic aux.img");
    assert_eq!(aux_bytes.len(), 4096);
    assert_eq!(&aux_bytes[0..8], b"AMKVAUX1");
}
