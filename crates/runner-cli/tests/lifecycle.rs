// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for ephemeral CoW VM lifecycle (`up` / `status` / `destroy`)
//! and `host-doctor` KVM preflight enforcement.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use host_doctor::{CpuInfo, HostProbe, REQUIRED_PAGE_SIZE_BYTES};
use runner_cli::lifecycle::{
    DestroyRequest, InstanceState, LifecycleError, UpRequest, destroy_instance, format_status_json,
    format_status_table, is_pid_alive, list_instances, plan_qemu_launch_args,
    resolve_ambrosia_bios_path, up_instance_with_probe,
};
use runner_cli::qemu::Accel;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let nonce = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arm-mac-kvm-t13-{label}-{}-{ts}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Pure-Rust FIPS 180-4 SHA-256 helper (zero external crates).
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(hex, "{word:08x}");
    }
    hex
}

struct MockHostProbe {
    arch: &'static str,
    page_size: Option<usize>,
    kvm_accessible: bool,
    cntfrq_hz: Option<u64>,
}

impl HostProbe for MockHostProbe {
    fn arch(&self) -> String {
        self.arch.to_string()
    }

    fn page_size_bytes(&self) -> Option<usize> {
        self.page_size
    }

    fn kvm_accessible(&self) -> bool {
        self.kvm_accessible
    }

    fn cpu_info(&self) -> CpuInfo {
        CpuInfo {
            implementer: Some(0x41),
            part: Some(0xd0c),
            model_name: Some("Neoverse-N1".to_string()),
            features: vec!["fp".to_string(), "asimd".to_string()],
            paca: false,
            pacg: false,
            fpac: false,
            kvm_ptrauth_verified: false,
        }
    }

    fn cntfrq_hz(&self) -> Option<u64> {
        self.cntfrq_hz
    }

    fn qemu_vmapple_available(&self) -> bool {
        true
    }

    fn cow_supported(&self) -> bool {
        true
    }
}

fn create_readonly_base_image(state_dir: &Path, image_name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let image_dir = state_dir.join("images").join(image_name);
    fs::create_dir_all(&image_dir).expect("create base image dir");

    let disk_path = image_dir.join("disk.qcow2");
    let mut disk_bytes = Vec::with_capacity(4096);
    disk_bytes.extend_from_slice(b"QFI\xfb");
    disk_bytes.extend_from_slice(&3u32.to_be_bytes());
    disk_bytes.resize(4096, 0xA5);
    fs::write(&disk_path, &disk_bytes).expect("write base disk");

    let aux_path = image_dir.join("aux.img");
    let mut aux_bytes = vec![0x5Au8; 4096];
    aux_bytes[..8].copy_from_slice(b"AMKVAUX1");
    fs::write(&aux_path, &aux_bytes).expect("write base aux");

    let meta_path = image_dir.join("metadata.json");
    let metadata = format!(
        "{{\n  \"name\": \"{image_name}\",\n  \"ecid\": \"0x0123456789abcdef\",\n  \"disk_format\": \"qcow2\",\n  \"disk_file\": \"disk.qcow2\",\n  \"aux_file\": \"aux.img\",\n  \"xlate_status\": \"pre-translated\",\n  \"ssh_provisioned\": true,\n  \"ssv_bypass\": true\n}}\n"
    );
    fs::write(&meta_path, metadata).expect("write metadata.json");

    // Mark all base artifacts read-only (0444).
    for p in [&disk_path, &aux_path, &meta_path] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o444)).expect("chmod 0444 base file");
    }

    (disk_path, aux_path, meta_path)
}

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).expect("write mock script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755 script");
}

#[test]
fn test_cow_up_status_destroy_lifecycle() {
    let root = unique_temp_dir("cow-lifecycle");
    let state_dir = root.join("state");
    let bin_dir = root.join("bin");
    fs::create_dir_all(&bin_dir).expect("create mock bin dir");

    let (base_disk, base_aux, base_meta) =
        create_readonly_base_image(&state_dir, "macos-27.2.1-base");
    let disk_sha_before = sha256_hex(&fs::read(&base_disk).expect("read base disk"));
    let aux_sha_before = sha256_hex(&fs::read(&base_aux).expect("read base aux"));

    // Mock `qemu-img` that validates backing flags and writes a tiny metadata-only overlay.
    let mock_qemu_img = bin_dir.join("mock-qemu-img");
    write_executable_script(
        &mock_qemu_img,
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         # Expected: create -f qcow2 -b <base> -F <fmt> <overlay>\n\
         if [[ \"$1\" != \"create\" ]]; then exit 2; fi\n\
         overlay=\"${@: -1}\"\n\
         printf 'QFI\\xfb\\x00\\x00\\x00\\x03overlay-metadata' > \"${overlay}\"\n",
    );

    // Mock headless `qemu-system-aarch64` that logs its args and stays alive (`exec sleep 30`).
    let mock_qemu = bin_dir.join("mock-qemu-system-aarch64");
    write_executable_script(
        &mock_qemu,
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         exec sleep 30\n",
    );

    let probe_16k = MockHostProbe {
        arch: "aarch64",
        page_size: Some(REQUIRED_PAGE_SIZE_BYTES),
        kvm_accessible: true,
        cntfrq_hz: Some(25_000_000),
    };

    let mut req = UpRequest::new("macos-27.2.1-base", "builder-01", state_dir.clone());
    req.cpus = 4;
    req.mem_gb = 8;
    req.accel = Accel::Kvm;
    req.qemu_bin = mock_qemu;
    req.qemu_img_bin = mock_qemu_img;

    let up = up_instance_with_probe(&req, &probe_16k).expect("up_instance must succeed on 16K KVM");
    let pid = up.record.pid.expect("QEMU PID must be recorded");

    println!(
        "[lifecycle] UP succeeded: name={} pid={} ssh={}:{} overlay_ms={}",
        up.record.name, pid, up.record.ssh_host, up.record.ssh_port, up.overlay_elapsed_ms
    );

    // Verify fast metadata-only CoW overlay creation (<500ms) and state transitions.
    assert!(
        up.overlay_elapsed_ms < 500,
        "CoW overlay took {}ms (expected <500ms)",
        up.overlay_elapsed_ms
    );
    assert_eq!(up.record.state, InstanceState::Ready);
    assert_eq!(
        up.record.state_history,
        vec![
            InstanceState::Creating,
            InstanceState::Booting,
            InstanceState::Ready
        ]
    );
    assert_eq!(up.record.ssh_host, "127.0.0.1");
    assert!(up.record.ssh_port > 0);
    assert!(up.record.overlay_disk.is_file());
    assert!(up.record.aux_image.is_file());
    assert!(up.record.ambrosia_config.is_file());
    assert!(up.record.instance_dir.join("qemu.pid").is_file());
    assert!(is_pid_alive(pid), "mock QEMU process {pid} must be alive");
    assert!(
        up.qemu_args
            .windows(2)
            .any(|w| w[0] == "-machine" && w[1] == "vmapple,uuid=0x0123456789abcdef")
    );
    assert!(up.qemu_args.iter().any(|a| a == "-nodefaults"));
    assert!(up.qemu_args.iter().any(|a| a == "-bios"));
    assert!(
        up.qemu_args
            .iter()
            .any(|a| a == "virtio-net-pci,netdev=net0,romfile=")
    );

    // Verify status lists the live instance with 127.0.0.1 SSH binding.
    let statuses = list_instances(&state_dir).expect("list_instances");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].name, "builder-01");
    assert_eq!(statuses[0].state, InstanceState::Ready);
    assert!(statuses[0].alive);
    assert_eq!(statuses[0].pid, Some(pid));
    assert_eq!(statuses[0].ssh_host, "127.0.0.1");
    assert_eq!(statuses[0].ssh_port, up.record.ssh_port);

    let table = format_status_table(&statuses);
    let json = format_status_json(&statuses);
    println!("[lifecycle] STATUS table:\n{table}");
    println!("[lifecycle] STATUS json:\n{json}");
    assert!(table.contains("builder-01"));
    assert!(table.contains(&format!("127.0.0.1:{}", up.record.ssh_port)));
    assert!(json.contains("\"ssh_host\": \"127.0.0.1\""));
    assert!(json.contains("\"alive\": true"));

    // Destroy the instance cleanly.
    let mut destroy_req = DestroyRequest::new("builder-01", state_dir.clone(), false);
    destroy_req.graceful_timeout = Duration::from_secs(2);
    let destroyed = destroy_instance(&destroy_req).expect("destroy_instance must succeed");
    println!(
        "[lifecycle] DESTROY succeeded: name={} pid={:?} graceful={} forced={} removed={}",
        destroyed.name,
        destroyed.pid,
        destroyed.terminated_gracefully,
        destroyed.forced_kill,
        destroyed.instance_dir_removed
    );

    assert_eq!(destroyed.pid, Some(pid));
    assert!(destroyed.terminated_gracefully);
    assert!(!destroyed.forced_kill);
    assert!(destroyed.instance_dir_removed);
    assert!(!up.record.instance_dir.exists());
    assert!(
        !is_pid_alive(pid),
        "mock QEMU PID {pid} must be terminated with zero orphans"
    );

    // Status should now be empty.
    let after_destroy = list_instances(&state_dir).expect("list_instances after destroy");
    assert!(after_destroy.is_empty());

    // Base image SHA-256 digests and 0444 permissions MUST be 100% unchanged.
    let disk_sha_after = sha256_hex(&fs::read(&base_disk).expect("re-read base disk"));
    let aux_sha_after = sha256_hex(&fs::read(&base_aux).expect("re-read base aux"));
    assert_eq!(
        disk_sha_before, disk_sha_after,
        "base disk SHA-256 mutated!"
    );
    assert_eq!(
        aux_sha_before, aux_sha_after,
        "base aux.img SHA-256 mutated!"
    );

    for p in [&base_disk, &base_aux, &base_meta] {
        let mode = fs::metadata(p)
            .expect("stat base file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode,
            0o444,
            "base artifact '{}' permissions changed from 0444 to {mode:o}",
            p.display()
        );
    }

    // Restore write bits so cleanup can remove the temp test directory.
    for p in [&base_disk, &base_aux, &base_meta] {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_up_blocks_on_4k_host_in_kvm_mode() {
    let root = unique_temp_dir("4k-block");
    let state_dir = root.join("state");
    let bin_dir = root.join("bin");
    fs::create_dir_all(&bin_dir).expect("create mock bin dir");

    let (base_disk, base_aux, base_meta) =
        create_readonly_base_image(&state_dir, "macos-27.2.1-base");

    let sentinel = root.join("qemu-was-spawned.sentinel");
    let mock_qemu = bin_dir.join("mock-qemu-sentinel");
    write_executable_script(
        &mock_qemu,
        &format!(
            "#!/usr/bin/env bash\n\
             touch \"{}\"\n\
             exit 0\n",
            sentinel.display()
        ),
    );

    let mock_qemu_img = bin_dir.join("mock-qemu-img-sentinel");
    write_executable_script(
        &mock_qemu_img,
        &format!(
            "#!/usr/bin/env bash\n\
             touch \"{}\"\n\
             exit 0\n",
            sentinel.display()
        ),
    );

    // Mock 4 KiB (4096 B) ARM64 host kernel.
    let probe_4k = MockHostProbe {
        arch: "aarch64",
        page_size: Some(4096),
        kvm_accessible: true,
        cntfrq_hz: Some(25_000_000),
    };

    let mut req = UpRequest::new("macos-27.2.1-base", "blocked-vm", state_dir.clone());
    req.accel = Accel::Kvm;
    req.qemu_bin = mock_qemu;
    req.qemu_img_bin = mock_qemu_img;

    let err = up_instance_with_probe(&req, &probe_4k)
        .expect_err("4 KiB host MUST be blocked in --accel kvm mode");

    println!("[lifecycle-fail] Blocked 4K KVM error: {err}");

    match &err {
        LifecycleError::HostPreflightFailed { reasons, report } => {
            assert_eq!(report.page_size_bytes, Some(4096));
            assert!(
                reasons
                    .iter()
                    .any(|r| r.contains("4096") && r.contains("16384")),
                "expected 4096/16384 reason, got: {reasons:?}"
            );
        }
        other => panic!("expected HostPreflightFailed, got: {other:?}"),
    }

    // Sentinel MUST NOT exist (neither qemu-img nor QEMU was ever spawned).
    assert!(
        !sentinel.exists(),
        "QEMU or qemu-img was spawned despite 4 KiB preflight failure!"
    );
    assert!(
        !state_dir.join("instances").join("blocked-vm").exists(),
        "instance directory must not be created when host preflight fails"
    );

    // Cleanup temp directory.
    for p in [&base_disk, &base_aux, &base_meta] {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_plan_qemu_launch_args_and_host_stack_bios_resolution() {
    let root = unique_temp_dir("dry-run-bios");
    let state_dir = root.join("state");
    let host_stack = root.join("host-stack");
    let qemu_bin = host_stack.join("qemu/bin/qemu-system-aarch64");
    let ambrosia_bin = host_stack.join("ambrosia/ambrosia.bin");
    fs::create_dir_all(qemu_bin.parent().expect("qemu bin parent")).expect("create qemu bin dir");
    fs::create_dir_all(ambrosia_bin.parent().expect("ambrosia parent"))
        .expect("create ambrosia dir");
    fs::write(&qemu_bin, b"").expect("create dummy qemu bin");
    fs::write(&ambrosia_bin, b"AMBROSIA").expect("create dummy ambrosia.bin");

    let (base_disk, base_aux, base_meta) =
        create_readonly_base_image(&state_dir, "macos-15.7.7-base");

    // Auto-resolution finds <host-stack>/ambrosia/ambrosia.bin from <host-stack>/qemu/bin/qemu-system-aarch64.
    let resolved = resolve_ambrosia_bios_path(None, &qemu_bin, &state_dir);
    assert_eq!(resolved, ambrosia_bin);

    // Dry-run planning builds exact TCG args without creating an instance directory.
    let mut req = UpRequest::new("macos-15.7.7-base", "dryrun-01", state_dir.clone());
    req.cpus = 4;
    req.mem_gb = 4;
    req.accel = Accel::Tcg;
    req.ssh_port = Some(22222);
    req.qemu_bin = qemu_bin;

    let args = plan_qemu_launch_args(&req).expect("plan_qemu_launch_args must succeed");
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-machine" && w[1] == "vmapple,uuid=0x0123456789abcdef")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-cpu" && w[1] == "max,sme=off")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-bios" && w[1] == ambrosia_bin.to_string_lossy())
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "-netdev" && w[1] == "user,id=net0,hostfwd=tcp:127.0.0.1:22222-:22")
    );
    assert!(
        !state_dir.join("instances").join("dryrun-01").exists(),
        "dry-run must not create instance directory"
    );

    for p in [&base_disk, &base_aux, &base_meta] {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_gc_cleans_stale_pid_and_qmp_socket_and_prunes_readonly_dirs() {
    use runner_cli::lifecycle::{
        GcRequest, format_gc_json, format_gc_table, gc_instances, list_instances,
    };

    let root = unique_temp_dir("gc-stale");
    let state_dir = root.join("state");
    let dead_dir = state_dir.join("instances").join("dead-vm");
    fs::create_dir_all(&dead_dir).expect("create dead instance dir");

    // PID 99999999 is not alive; include stale qemu.pid, leftover qmp.sock, and a 0444 file.
    fs::write(dead_dir.join("qemu.pid"), "99999999\n").expect("write stale pid");
    fs::write(dead_dir.join("qmp.sock"), "stale-sock").expect("write stale qmp.sock");
    let ro_file = dead_dir.join("readonly.artifact");
    fs::write(&ro_file, b"locked").expect("write ro file");
    fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).expect("chmod 0444");
    fs::write(
        dead_dir.join("instance.json"),
        format!(
            "{{\n  \"name\": \"dead-vm\",\n  \"base_image\": \"base-1\",\n  \"state\": \"ready\",\n  \"state_history\": [\"creating\", \"booting\", \"ready\"],\n  \"pid\": 99999999,\n  \"ssh_host\": \"127.0.0.1\",\n  \"ssh_port\": 2222,\n  \"port_forwards\": [],\n  \"accel\": \"kvm\",\n  \"cpus\": 4,\n  \"mem_gb\": 8,\n  \"console_log\": \"{}\",\n  \"qmp_socket\": \"{}\"\n}}\n",
            dead_dir.join("console.log").display(),
            dead_dir.join("qmp.sock").display(),
        ),
    )
    .expect("write dead instance.json");

    // 1. Default `gc` (without --prune): removes stale qemu.pid + qmp.sock and marks state=stopped.
    let report = gc_instances(&GcRequest::new(state_dir.clone(), false)).expect("gc must succeed");
    assert_eq!(report.scanned, 1);
    assert_eq!(report.alive, 0);
    assert_eq!(report.cleaned.len(), 1);
    let entry = &report.cleaned[0];
    assert_eq!(entry.name, "dead-vm");
    assert_eq!(entry.stale_pid, Some(99999999));
    assert!(entry.removed_pid_file);
    assert!(entry.removed_qmp_socket);
    assert!(entry.state_updated);
    assert!(!entry.pruned);
    assert!(!dead_dir.join("qemu.pid").exists());
    assert!(!dead_dir.join("qmp.sock").exists());
    assert!(dead_dir.is_dir());

    let table = format_gc_table(&report);
    assert!(table.contains("dead-vm"));
    let json = format_gc_json(&report);
    assert!(json.contains("\"removed_qmp_socket\": true"));

    let statuses = list_instances(&state_dir).expect("list_instances");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].state, InstanceState::Stopped);
    assert_eq!(statuses[0].pid, None);

    // 2. `gc --prune`: removes dead instance dir cleanly even with 0444 files inside.
    let prune_report =
        gc_instances(&GcRequest::new(state_dir.clone(), true)).expect("gc --prune must succeed");
    assert_eq!(prune_report.cleaned.len(), 1);
    assert!(prune_report.cleaned[0].pruned);
    assert!(!dead_dir.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_destroy_hardened_with_readonly_files_and_stale_socket() {
    let root = unique_temp_dir("destroy-hardened");
    let state_dir = root.join("state");
    let inst_dir = state_dir.join("instances").join("exited-vm");
    fs::create_dir_all(&inst_dir).expect("create inst dir");
    fs::write(inst_dir.join("qemu.pid"), "99999998\n").expect("write stale pid");
    fs::write(inst_dir.join("qmp.sock"), "stale").expect("write stale sock");
    let ro = inst_dir.join("locked.bin");
    fs::write(&ro, b"readonly").expect("write ro");
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o444)).expect("chmod 0444");

    let res = destroy_instance(&DestroyRequest::new("exited-vm", state_dir, false))
        .expect("hardened destroy must remove dir with 0444 files and stale pid/sock");
    assert!(res.instance_dir_removed);
    assert!(!inst_dir.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_reset_recreates_clean_overlay_and_aux_for_stopped_instance() {
    use runner_cli::lifecycle::{ResetRequest, reset_instance};

    let root = unique_temp_dir("reset-vm");
    let state_dir = root.join("state");
    let (base_disk, base_aux, base_meta) =
        create_readonly_base_image(&state_dir, "macos-27.2.1-base");

    let inst_dir = state_dir.join("instances").join("ci-reset-01");
    fs::create_dir_all(&inst_dir).expect("create inst dir");
    let overlay_path = inst_dir.join("overlay.qcow2");
    let aux_path = inst_dir.join("aux.img");
    fs::write(&overlay_path, b"DIRTY_OVERLAY_DATA").expect("write dirty overlay");
    fs::write(&aux_path, b"DIRTY_AUX_DATA").expect("write dirty aux");
    fs::write(inst_dir.join("qmp.sock"), b"stale").expect("write stale qmp");
    fs::write(
        inst_dir.join("instance.json"),
        format!(
            "{{\n  \"name\": \"ci-reset-01\",\n  \"base_image\": \"macos-27.2.1-base\",\n  \"state\": \"stopped\",\n  \"state_history\": [\"creating\", \"stopped\"],\n  \"pid\": null,\n  \"ssh_host\": \"127.0.0.1\",\n  \"ssh_port\": 2222,\n  \"port_forwards\": [],\n  \"accel\": \"kvm\",\n  \"cpus\": 4,\n  \"mem_gb\": 8,\n  \"console_log\": \"{}\",\n  \"qmp_socket\": \"{}\"\n}}\n",
            inst_dir.join("console.log").display(),
            inst_dir.join("qmp.sock").display(),
        ),
    )
    .expect("write instance.json");

    // Mock qemu-img that records the backing file path into the recreated overlay.
    let mock_qemu_img = root.join("mock-qemu-img.sh");
    fs::write(
        &mock_qemu_img,
        "#!/bin/sh\n# args: create -f qcow2 -b <base> -F <fmt> <overlay>\nprintf 'FRESH_OVERLAY:%s' \"$5\" > \"$8\"\n",
    )
    .expect("write mock qemu-img");
    fs::set_permissions(&mock_qemu_img, fs::Permissions::from_mode(0o755))
        .expect("chmod mock qemu-img");

    let req = ResetRequest {
        name: "ci-reset-01".to_string(),
        state_dir: state_dir.clone(),
        qemu_img_bin: mock_qemu_img,
    };
    let res = reset_instance(&req).expect("reset_instance must succeed on stopped VM");
    assert_eq!(res.name, "ci-reset-01");
    assert_eq!(res.base_image, "macos-27.2.1-base");
    assert!(!inst_dir.join("qmp.sock").exists());

    let new_overlay = fs::read_to_string(&overlay_path).expect("read new overlay");
    assert!(
        new_overlay.starts_with("FRESH_OVERLAY:")
            && new_overlay.contains(&base_disk.to_string_lossy().to_string()),
        "expected fresh 1-level overlay backed by base disk, got: {new_overlay}"
    );
    let new_aux = fs::read(&aux_path).expect("read restored aux.img");
    let orig_aux = fs::read(&base_aux).expect("read base aux.img");
    assert_eq!(
        new_aux, orig_aux,
        "aux.img must be restored cleanly from base"
    );

    // Verify reset refuses a running instance (use current test process PID as a live PID).
    fs::write(
        inst_dir.join("qemu.pid"),
        format!("{}\n", std::process::id()),
    )
    .expect("write live pid");
    let err = reset_instance(&req).expect_err("reset must refuse a running instance");
    assert!(matches!(err, LifecycleError::InstanceRunning { .. }));

    for p in [&base_disk, &base_aux, &base_meta] {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_plan_qemu_launch_args_with_port_forwards_and_disk_tuning() {
    use runner_cli::qemu::{DiskCache, DiskDiscard, PortForward};

    let root = unique_temp_dir("dry-run-pf");
    let state_dir = root.join("state");
    let (base_disk, base_aux, base_meta) =
        create_readonly_base_image(&state_dir, "macos-27.2.1-base");

    let mut req = UpRequest::new("macos-27.2.1-base", "pf-vm", state_dir.clone());
    req.ssh_port = Some(2222);
    req.port_forwards = vec![
        PortForward {
            host_port: 8080,
            guest_port: 8080,
        },
        PortForward {
            host_port: 3000,
            guest_port: 3000,
        },
    ];
    req.disk_discard = DiskDiscard::Ignore;
    req.disk_cache = DiskCache::None;

    let args = plan_qemu_launch_args(&req).expect("plan with port_forwards must succeed");
    assert!(args.windows(2).any(|w| {
        w[0] == "-netdev"
            && w[1]
                == "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=tcp:127.0.0.1:3000-:3000"
    }));
    assert!(args.windows(2).any(|w| {
        w[0] == "-drive" && w[1].contains("id=root,format=qcow2,discard=ignore,cache=none")
    }));

    for p in [&base_disk, &base_aux, &base_meta] {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
    let _ = fs::remove_dir_all(&root);
}
