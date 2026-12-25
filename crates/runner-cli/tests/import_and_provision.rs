// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for PL011 single-user SSH provisioning (`provision.rs`)
//! and Mac `Virtualization.framework` image import (`import.rs`).

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use runner_cli::ambrosia::{BootMode, SINGLE_USER_PROVISION_BOOT_ARGS};
use runner_cli::import::{
    DiskFormat, EXIT_CODE_UNTRANSLATED_SSV, HostXlatePolicy, ImportError, ImportRequest,
    QCOW2_MAGIC, XlateStatus, import_image, validate_ecid, validate_image_name,
};
use runner_cli::provision::{
    ProvisionConfig, ProvisionError, qemu_serial_socket_arg, run_pl011_single_user_provision,
    validate_ssh_pubkey,
};

/// Valid synthetic OpenSSH `ssh-ed25519` public key (not a real user key).
const TEST_ED25519_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl builder@arm-mac-kvm";

/// Hygiene-safe placeholder 64-bit hex ECID.
const PLACEHOLDER_ECID: &str = "0x0123456789abcdef";

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/amk-t12-{prefix}-{}-{id}", std::process::id()));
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
        // Restore write permissions on read-only base artifacts before removing temp dir.
        if let Ok(entries) = fs::read_dir(self.path.join("images")) {
            for entry in entries.flatten() {
                if let Ok(files) = fs::read_dir(entry.path()) {
                    for f in files.flatten() {
                        let _ = fs::set_permissions(f.path(), fs::Permissions::from_mode(0o644));
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_synthetic_qcow2(path: &Path) {
    let mut buf = vec![0u8; 104];
    buf[0..4].copy_from_slice(&QCOW2_MAGIC);
    // QCOW2 version 3 (big-endian)
    buf[4..8].copy_from_slice(&3u32.to_be_bytes());
    let mut file = File::create(path).expect("create synthetic qcow2");
    file.write_all(&buf).expect("write synthetic qcow2");
}

fn write_synthetic_raw_gpt(path: &Path) {
    let mut buf = vec![0u8; 1024];
    // Protective MBR signature at offset 510..512
    buf[510] = 0x55;
    buf[511] = 0xAA;
    // GPT header signature at LBA 1 (offset 512..520)
    buf[512..520].copy_from_slice(b"EFI PART");
    let mut file = File::create(path).expect("create synthetic raw gpt");
    file.write_all(&buf).expect("write synthetic raw gpt");
}

fn write_synthetic_aux(path: &Path) {
    // Non-empty synthetic auxiliary storage blob (no Apple magic headers).
    let buf = vec![0xA5u8; 4096];
    fs::write(path, buf).expect("write synthetic aux");
}

mod import_and_provision {
    use super::*;

    #[test]
    fn test_pl011_single_user_ssh_provision_and_import() {
        let tmp = TempDirGuard::new("happy");
        let sock_path = tmp.path().join("console.sock");

        assert_eq!(
            qemu_serial_socket_arg(&sock_path),
            format!("unix:{},server,nowait", sock_path.display())
        );

        let listener = UnixListener::bind(&sock_path).expect("bind mock PL011 Unix socket");

        // Spawn mock PL011 single-user serial console responder thread.
        let responder = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept provisioner connection");
            let mut writer = stream.try_clone().expect("clone stream for writer");
            let mut reader = BufReader::new(stream);

            writer
            .write_all(b"Singleuser boot -- fsck not done\r\nRoot device is mounted read-only\r\n:/ root# ")
            .expect("send initial single-user prompt");
            writer.flush().expect("flush initial prompt");

            let mut received_commands = Vec::new();
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read command line");
                if n == 0 {
                    break;
                }
                let cmd = line.trim().to_string();
                received_commands.push(cmd.clone());

                if cmd.contains("halt") {
                    writer
                        .write_all(b"syncing disks... done\r\nSystem halted.\r\n")
                        .expect("send halt banner");
                    writer.flush().expect("flush halt banner");
                    break;
                }

                writer
                    .write_all(b"ok\r\n:/ root# ")
                    .expect("send prompt ack");
                writer.flush().expect("flush prompt ack");
            }
            received_commands
        });

        let mut config = ProvisionConfig::for_builder(TEST_ED25519_PUBKEY);
        config.connect_timeout = Duration::from_secs(5);
        config.read_timeout = Duration::from_secs(5);
        config.write_timeout = Duration::from_secs(5);

        let transcript = run_pl011_single_user_provision(&sock_path, &config)
            .expect("PL011 single-user provisioning should succeed");
        let received_commands = responder.join().expect("join mock PL011 responder");

        assert_eq!(transcript.boot_mode, BootMode::SingleUserProvision);
        assert_eq!(transcript.boot_args, SINGLE_USER_PROVISION_BOOT_ARGS);
        assert!(transcript.halted, "guest must be cleanly halted");
        assert_eq!(transcript.steps.len(), 7);
        assert_eq!(received_commands.len(), 7);

        // Assert every required bootstrap step appears in the transcript.
        assert!(transcript.raw_log.contains("mount -uw /Volumes/Data"));
        assert!(transcript.raw_log.contains(".AppleSetupDone"));
        assert!(transcript.raw_log.contains("builder"));
        assert!(transcript.raw_log.contains("NOPASSWD: ALL"));
        assert!(transcript.raw_log.contains("authorized_keys"));
        assert!(transcript.raw_log.contains(TEST_ED25519_PUBKEY));
        assert!(transcript.raw_log.contains("com.openssh.sshd"));
        assert!(
            transcript
                .raw_log
                .contains("pmset -a sleep 0 displaysleep 0 disksleep 0")
        );
        assert!(transcript.raw_log.contains("halt"));

        // Now import a valid synthetic QCOW2 + aux.img + validated SSH public key.
        let src_disk = tmp.path().join("macos-source.qcow2");
        let src_aux = tmp.path().join("aux-source.bin");
        let src_pubkey = tmp.path().join("builder.pub");
        write_synthetic_qcow2(&src_disk);
        write_synthetic_aux(&src_aux);
        fs::write(&src_pubkey, format!("{TEST_ED25519_PUBKEY}\n")).expect("write pubkey");

        let req = ImportRequest {
            disk_path: src_disk,
            aux_path: src_aux,
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "macos-27.2.1-base".to_string(),
            ssh_pubkey_path: Some(src_pubkey),
            xlate_status: XlateStatus::PreTranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: None,
        };

        let imported =
            import_image(&req).expect("valid pre-translated QCOW2 import should succeed");

        assert_eq!(imported.metadata.name, "macos-27.2.1-base");
        assert_eq!(imported.metadata.ecid, PLACEHOLDER_ECID);
        assert_eq!(imported.metadata.disk_format, DiskFormat::Qcow2);
        assert_eq!(imported.metadata.xlate_status, XlateStatus::PreTranslated);
        assert!(imported.metadata.ssh_provisioned);
        assert!(imported.metadata.ssv_bypass);

        // Verify all normalized base artifacts exist and are read-only (0o444).
        for artifact in [
            &imported.disk_path,
            &imported.aux_path,
            &imported.metadata_path,
        ] {
            assert!(
                artifact.is_file(),
                "missing artifact {}",
                artifact.display()
            );
            let mode = fs::metadata(artifact)
                .expect("stat artifact")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o444,
                "artifact {} must be read-only 0444",
                artifact.display()
            );
        }

        let metadata_json =
            fs::read_to_string(&imported.metadata_path).expect("read metadata.json");
        assert!(metadata_json.contains("\"name\": \"macos-27.2.1-base\""));
        assert!(metadata_json.contains("\"disk_format\": \"qcow2\""));
        assert!(metadata_json.contains("\"xlate_status\": \"pre-translated\""));
        assert!(metadata_json.contains("\"ssh_provisioned\": true"));
        assert!(metadata_json.contains("\"ssv_bypass\": true"));

        println!("=== PL011 Provision Transcript ===\n{}", transcript.raw_log);
        println!("=== Imported metadata.json ===\n{metadata_json}");
    }

    #[test]
    fn test_import_rejects_untranslated_apfs_on_non_pac_host() {
        let tmp = TempDirGuard::new("ssv-reject");
        let src_disk = tmp.path().join("sealed-macos.qcow2");
        let src_aux = tmp.path().join("aux-source.bin");
        write_synthetic_qcow2(&src_disk);
        write_synthetic_aux(&src_aux);

        // 1. Library API check
        let req = ImportRequest {
            disk_path: src_disk.clone(),
            aux_path: src_aux.clone(),
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "untranslated-base".to_string(),
            ssh_pubkey_path: None,
            xlate_status: XlateStatus::Untranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: None,
        };

        let err = import_image(&req).expect_err("untranslated image on non-PAC host must fail");
        assert_eq!(err.exit_code(), EXIT_CODE_UNTRANSLATED_SSV);
        assert_eq!(err.exit_code(), 2);
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("mac-pretranslate-image.sh"),
            "expected remediation mentioning mac-pretranslate-image.sh, got: {err_msg}"
        );
        assert!(
            err_msg.contains("restore --ipsw"),
            "expected remediation mentioning restore --ipsw, got: {err_msg}"
        );
        assert!(
            !tmp.path().join("images/untranslated-base").exists(),
            "no partial image directory may be created on refusal"
        );

        // 2. CLI binary exit code 2 check
        let bin = env!("CARGO_BIN_EXE_arm-mac-kvm");
        let output = Command::new(bin)
            .args([
                "import",
                "--disk",
                src_disk.to_str().expect("utf8 disk path"),
                "--aux",
                src_aux.to_str().expect("utf8 aux path"),
                "--ecid",
                PLACEHOLDER_ECID,
                "--name",
                "untranslated-cli",
                "--xlate-status",
                "untranslated",
                "--host-xlate-policy",
                "arm64-xlate-required",
                "--state-dir",
                tmp.path().to_str().expect("utf8 state dir"),
            ])
            .output()
            .expect("execute arm-mac-kvm import");

        assert_eq!(
            output.status.code(),
            Some(2),
            "CLI must exit with code 2 on untranslated SSV refusal; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("mac-pretranslate-image.sh"));
        assert!(stderr.contains("restore --ipsw"));
        println!("=== Untranslated SSV Refusal (exit code 2) ===\n{stderr}");
    }

    #[test]
    fn test_import_rejects_malformed_ecid_and_bad_name() {
        assert!(matches!(
            validate_ecid(""),
            Err(ImportError::InvalidEcid(_))
        ));
        assert!(matches!(
            validate_ecid("not-hex"),
            Err(ImportError::InvalidEcid(_))
        ));
        assert!(matches!(
            validate_ecid("0x1234567890abcdef0"),
            Err(ImportError::InvalidEcid(_))
        ));
        assert!(matches!(
            validate_ecid("0000000000000000"),
            Err(ImportError::InvalidEcid(_))
        ));
        assert_eq!(
            validate_ecid("0xdeadbeefdeadbeef").expect("valid ecid"),
            "0xdeadbeefdeadbeef"
        );

        assert!(matches!(
            validate_image_name("../escape"),
            Err(ImportError::InvalidImageName(_))
        ));
        assert!(matches!(
            validate_image_name("bad/name"),
            Err(ImportError::InvalidImageName(_))
        ));
        assert!(matches!(
            validate_image_name(""),
            Err(ImportError::InvalidImageName(_))
        ));
    }

    #[test]
    fn test_rejects_private_key_and_malformed_ssh_pubkey() {
        let private_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n";
        assert!(matches!(
            validate_ssh_pubkey(private_key),
            Err(ProvisionError::PrivateKeyRejected)
        ));

        let rsa_private =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n";
        assert!(matches!(
            validate_ssh_pubkey(rsa_private),
            Err(ProvisionError::PrivateKeyRejected)
        ));

        assert!(matches!(
            validate_ssh_pubkey("ssh-dss AAAAB3NzaC1kc3MAAACBAP1234567890"),
            Err(ProvisionError::InvalidSshPublicKey(_))
        ));
        assert!(matches!(
            validate_ssh_pubkey("ssh-ed25519 not!valid!base64!"),
            Err(ProvisionError::InvalidSshPublicKey(_))
        ));

        // Also verify import_image rejects a private key passed via --ssh-pubkey.
        let tmp = TempDirGuard::new("privkey-reject");
        let src_disk = tmp.path().join("valid.qcow2");
        let src_aux = tmp.path().join("aux-source.bin");
        let bad_key_path = tmp.path().join("id_ed25519");
        write_synthetic_qcow2(&src_disk);
        write_synthetic_aux(&src_aux);
        fs::write(&bad_key_path, private_key).expect("write fake private key");

        let req = ImportRequest {
            disk_path: src_disk,
            aux_path: src_aux,
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "privkey-test".to_string(),
            ssh_pubkey_path: Some(bad_key_path),
            xlate_status: XlateStatus::PreTranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: None,
        };

        let err = import_image(&req).expect_err("private key as --ssh-pubkey must be rejected");
        assert!(matches!(
            err,
            ImportError::InvalidSshPubkey(ProvisionError::PrivateKeyRejected)
        ));
        println!("=== Private Key Rejection ===\n{err}");
    }

    #[test]
    fn test_import_rejects_invalid_disk_header() {
        let tmp = TempDirGuard::new("bad-disk");
        let bad_disk = tmp.path().join("garbage.img");
        let src_aux = tmp.path().join("aux-source.bin");
        fs::write(
            &bad_disk,
            b"this is definitely not a qcow2 or raw disk image",
        )
        .expect("write garbage");
        write_synthetic_aux(&src_aux);

        let req = ImportRequest {
            disk_path: bad_disk,
            aux_path: src_aux.clone(),
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "bad-disk-test".to_string(),
            ssh_pubkey_path: None,
            xlate_status: XlateStatus::PreTranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: None,
        };

        let err = import_image(&req).expect_err("garbage disk header must be rejected");
        assert!(matches!(err, ImportError::InvalidDiskHeader { .. }));
        println!("=== Invalid Disk Header Rejection ===\n{err}");

        // Also test corrupted QCOW2 version.
        let bad_qcow2 = tmp.path().join("bad-ver.qcow2");
        let mut buf = vec![0u8; 104];
        buf[0..4].copy_from_slice(&QCOW2_MAGIC);
        buf[4..8].copy_from_slice(&99u32.to_be_bytes());
        fs::write(&bad_qcow2, buf).expect("write bad qcow2");

        let req_v99 = ImportRequest {
            disk_path: bad_qcow2,
            aux_path: src_aux,
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "bad-qcow2-ver".to_string(),
            ssh_pubkey_path: None,
            xlate_status: XlateStatus::PreTranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: None,
        };
        assert!(matches!(
            import_image(&req_v99),
            Err(ImportError::InvalidDiskHeader { .. })
        ));
    }

    #[test]
    fn test_import_allows_raw_gpt_on_apple_silicon_untranslated() {
        let tmp = TempDirGuard::new("raw-apple");
        let raw_disk = tmp.path().join("disk.raw");
        let src_aux = tmp.path().join("aux-source.bin");
        write_synthetic_raw_gpt(&raw_disk);
        write_synthetic_aux(&src_aux);

        let req = ImportRequest {
            disk_path: raw_disk,
            aux_path: src_aux,
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "apple-native-raw".to_string(),
            ssh_pubkey_path: None,
            xlate_status: XlateStatus::Untranslated,
            host_xlate_policy: HostXlatePolicy::AppleSiliconNative,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: None,
        };

        let imported = import_image(&req)
            .expect("untranslated raw GPT import should succeed on Apple Silicon");
        assert_eq!(imported.metadata.disk_format, DiskFormat::Raw);
        assert_eq!(imported.metadata.xlate_status, XlateStatus::Untranslated);
        assert!(!imported.metadata.ssv_bypass);
        assert!(!imported.metadata.ssh_provisioned);
    }

    #[test]
    fn test_import_rejects_deep_qcow2_backing_chain_unless_allowed() {
        use runner_cli::import::parse_qcow2_backing_chain_depth;

        // Direct JSON parser unit checks
        assert_eq!(
            parse_qcow2_backing_chain_depth(r#"[{"filename":"base.qcow2"}]"#),
            Some(0)
        );
        assert_eq!(
            parse_qcow2_backing_chain_depth(
                r#"[{"filename":"l1.qcow2","backing-filename":"base.qcow2"},{"filename":"base.qcow2"}]"#
            ),
            Some(1)
        );
        assert_eq!(
            parse_qcow2_backing_chain_depth(
                r#"[{"filename":"l2.qcow2"},{"filename":"l1.qcow2"},{"filename":"base.qcow2"}]"#
            ),
            Some(2)
        );

        let tmp = TempDirGuard::new("deep-backing");
        let src_disk = tmp.path().join("deep.qcow2");
        let src_aux = tmp.path().join("aux-source.bin");
        write_synthetic_qcow2(&src_disk);
        write_synthetic_aux(&src_aux);

        // Mock qemu-img reporting a 2-level backing chain (3 objects in array).
        let mock_qemu_img = tmp.path().join("mock-qemu-img.sh");
        fs::write(
            &mock_qemu_img,
            "#!/bin/sh\necho '[{\"filename\":\"l2.qcow2\"},{\"filename\":\"l1.qcow2\"},{\"filename\":\"base.qcow2\"}]'\n",
        )
        .expect("write mock qemu-img");
        fs::set_permissions(&mock_qemu_img, fs::Permissions::from_mode(0o755))
            .expect("chmod mock qemu-img");

        let req_reject = ImportRequest {
            disk_path: src_disk.clone(),
            aux_path: src_aux.clone(),
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "deep-rejected".to_string(),
            ssh_pubkey_path: None,
            xlate_status: XlateStatus::PreTranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: false,
            qemu_img_bin: Some(mock_qemu_img.clone()),
        };

        let err =
            import_image(&req_reject).expect_err("backing depth 2 must be rejected by default");
        assert!(
            matches!(
                err,
                ImportError::DeepBackingChain {
                    depth: 2,
                    max_depth: 1,
                    ..
                }
            ),
            "expected DeepBackingChain(depth=2, max_depth=1), got {err:?}"
        );

        // With allow_deep_backing = true, import succeeds.
        let req_allow = ImportRequest {
            disk_path: src_disk,
            aux_path: src_aux,
            ecid: PLACEHOLDER_ECID.to_string(),
            name: "deep-allowed".to_string(),
            ssh_pubkey_path: None,
            xlate_status: XlateStatus::PreTranslated,
            host_xlate_policy: HostXlatePolicy::Arm64XlateRequired,
            state_dir: tmp.path().to_path_buf(),
            allow_deep_backing: true,
            qemu_img_bin: Some(mock_qemu_img),
        };
        let imported =
            import_image(&req_allow).expect("import must succeed when allow_deep_backing=true");
        assert_eq!(imported.metadata.name, "deep-allowed");
    }
}
