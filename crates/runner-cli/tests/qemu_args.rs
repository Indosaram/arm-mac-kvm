// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for headless `qemu-system-aarch64 -machine vmapple` (QEMU 11.2.0) argument generation.

use std::path::PathBuf;

use runner_cli::qemu::{
    Accel, DEFAULT_VSOCK_GUEST_CID, DiskCache, DiskDiscard, LOOPBACK_IPV4, PortForward,
    QemuArgError, QemuLaunchConfig, build_qemu_args,
};

fn sample_config(accel: Accel, probe_vsock: bool) -> QemuLaunchConfig {
    QemuLaunchConfig {
        instance_name: "ci-macos-01".to_string(),
        instance_dir: PathBuf::from("/tmp/arm-mac-kvm/instances/ci-macos-01"),
        root_disk_overlay: PathBuf::from("/tmp/arm-mac-kvm/instances/ci-macos-01/overlay.qcow2"),
        aux_image: PathBuf::from("/tmp/arm-mac-kvm/instances/ci-macos-01/aux.img"),
        ambrosia_firmware: PathBuf::from("/tmp/arm-mac-kvm/host-stack/ambrosia/ambrosia.bin"),
        cpus: 4,
        mem_gb: 8,
        accel,
        ssh_bind_host: LOOPBACK_IPV4.to_string(),
        ssh_port: 2222,
        port_forwards: Vec::new(),
        disk_discard: DiskDiscard::Unmap,
        disk_cache: DiskCache::Writeback,
        ecid: Some("0x0123456789abcdef".to_string()),
        probe_vsock,
        vsock_guest_cid: DEFAULT_VSOCK_GUEST_CID,
    }
}

fn has_flag_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|w| w[0] == flag && w[1] == value)
}

#[test]
fn qemu_args_headless_kvm_invariants() {
    let cfg = sample_config(Accel::Kvm, false);
    let args = build_qemu_args(&cfg).expect("valid headless KVM config must build");
    let joined = args.join(" ");

    println!("[qemu_args] KVM headless args: {joined}");

    // Machine & accelerator (QEMU 11.2.0 vmapple)
    assert!(has_flag_pair(
        &args,
        "-machine",
        "vmapple,uuid=0x0123456789abcdef"
    ));
    assert!(has_flag_pair(&args, "-accel", "kvm"));
    assert!(has_flag_pair(&args, "-cpu", "host"));
    assert!(has_flag_pair(&args, "-smp", "4"));
    assert!(has_flag_pair(&args, "-m", "8G"));

    // Headless display, -nodefaults, PL011 serial log, and Unix monitor socket
    assert!(has_flag_pair(&args, "-display", "none"));
    assert!(args.iter().any(|a| a == "-nodefaults"));
    assert!(has_flag_pair(
        &args,
        "-serial",
        "file:/tmp/arm-mac-kvm/instances/ci-macos-01/console.log"
    ));
    assert!(has_flag_pair(
        &args,
        "-monitor",
        "unix:/tmp/arm-mac-kvm/instances/ci-macos-01/qmp.sock,server,nowait"
    ));

    // Ambrosia firmware binary
    assert!(has_flag_pair(
        &args,
        "-bios",
        "/tmp/arm-mac-kvm/host-stack/ambrosia/ambrosia.bin"
    ));

    // pflash drives (Ambrosia 0.1.5 + QEMU 11.2.0 vmapple)
    assert!(has_flag_pair(
        &args,
        "-drive",
        "file=/tmp/arm-mac-kvm/instances/ci-macos-01/aux.img,if=pflash,format=raw,file.locking=off"
    ));
    assert!(has_flag_pair(
        &args,
        "-drive",
        "file=/tmp/arm-mac-kvm/instances/ci-macos-01/overlay.qcow2,if=pflash,format=qcow2,readonly=on,file.locking=off"
    ));

    // virtio-blk drives (aux + root)
    assert!(has_flag_pair(
        &args,
        "-drive",
        "file=/tmp/arm-mac-kvm/instances/ci-macos-01/aux.img,if=none,id=aux,format=raw,file.locking=off"
    ));
    assert!(has_flag_pair(
        &args,
        "-device",
        "vmapple-virtio-blk-pci,drive=aux,variant=aux"
    ));
    assert!(has_flag_pair(
        &args,
        "-drive",
        "file=/tmp/arm-mac-kvm/instances/ci-macos-01/overlay.qcow2,if=none,id=root,format=qcow2,discard=unmap,cache=writeback,file.locking=off"
    ));
    assert!(has_flag_pair(
        &args,
        "-device",
        "vmapple-virtio-blk-pci,drive=root,variant=root"
    ));

    // Loopback-only SSH forwarding with romfile=
    assert!(has_flag_pair(
        &args,
        "-netdev",
        "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22"
    ));
    assert!(has_flag_pair(
        &args,
        "-device",
        "virtio-net-pci,netdev=net0,romfile="
    ));

    // Optional vsock omitted by default
    assert!(!joined.contains("vhost-vsock-pci"));

    // Legacy vmapple device flags and forbidden headless / security flags MUST NOT appear
    let lower = joined.to_ascii_lowercase();
    assert!(!args.iter().any(|a| a == "-nographic"));
    assert!(!lower.contains("vmapple-cfg"));
    assert!(!lower.contains("vmapple-aes"));
    assert!(!lower.contains("vmapple-bdif"));
    assert!(!lower.contains("reims-vgpu"));
    assert!(!lower.contains("mac-pvg"));
    assert!(!lower.contains("vulkan"));
    assert!(!lower.contains("0.0.0.0"));
}

#[test]
fn qemu_args_tcg_mode_and_optional_probe_vsock() {
    let cfg = sample_config(Accel::Tcg, true);
    let args = build_qemu_args(&cfg).expect("valid TCG + probe-vsock config must build");
    let joined = args.join(" ");

    assert!(has_flag_pair(&args, "-accel", "tcg"));
    assert!(has_flag_pair(&args, "-cpu", "max,sme=off"));
    assert!(has_flag_pair(
        &args,
        "-device",
        "vhost-vsock-pci,guest-cid=3"
    ));
    assert!(!args.iter().any(|a| a == "-nographic"));
    assert!(!joined.to_ascii_lowercase().contains("reims-vgpu"));
    assert!(!joined.to_ascii_lowercase().contains("mac-pvg"));
    assert!(!joined.to_ascii_lowercase().contains("vulkan"));
    assert!(!joined.contains("0.0.0.0"));
}

#[test]
fn qemu_args_without_ecid_omits_uuid() {
    let mut cfg = sample_config(Accel::Kvm, false);
    cfg.ecid = None;
    let args = build_qemu_args(&cfg).expect("config without ECID must build");
    assert!(has_flag_pair(&args, "-machine", "vmapple"));
    assert!(!args.iter().any(|a| a.contains("uuid=")));
}

#[test]
fn qemu_args_validation_rejects_invalid_inputs_and_non_loopback() {
    let mut bad_port = sample_config(Accel::Kvm, false);
    bad_port.ssh_port = 0;
    assert_eq!(
        build_qemu_args(&bad_port),
        Err(QemuArgError::InvalidSshPort(0))
    );

    let mut bad_cpus = sample_config(Accel::Kvm, false);
    bad_cpus.cpus = 0;
    assert_eq!(
        build_qemu_args(&bad_cpus),
        Err(QemuArgError::InvalidCpus(0))
    );

    let mut bad_mem = sample_config(Accel::Kvm, false);
    bad_mem.mem_gb = 0;
    assert_eq!(
        build_qemu_args(&bad_mem),
        Err(QemuArgError::InvalidMemoryGb(0))
    );

    for host in ["0.0.0.0", "::", "192.168.1.50", "localhost", ""] {
        let mut non_loopback = sample_config(Accel::Kvm, false);
        non_loopback.ssh_bind_host = host.to_string();
        assert_eq!(
            build_qemu_args(&non_loopback),
            Err(QemuArgError::NonLoopbackBind(host.to_string())),
            "host '{host}' must be rejected"
        );
    }

    let mut bad_cid = sample_config(Accel::Kvm, true);
    bad_cid.vsock_guest_cid = 2;
    assert_eq!(
        build_qemu_args(&bad_cid),
        Err(QemuArgError::InvalidVsockCid(2))
    );

    let mut bad_path = sample_config(Accel::Kvm, false);
    bad_path.root_disk_overlay = PathBuf::from("/tmp/bad,path/overlay.qcow2");
    assert!(matches!(
        build_qemu_args(&bad_path),
        Err(QemuArgError::InvalidPath {
            field: "root_disk_overlay",
            ..
        })
    ));

    let mut bad_bios = sample_config(Accel::Kvm, false);
    bad_bios.ambrosia_firmware = PathBuf::from("/tmp/bad,bios/ambrosia.bin");
    assert!(matches!(
        build_qemu_args(&bad_bios),
        Err(QemuArgError::InvalidPath {
            field: "ambrosia_firmware",
            ..
        })
    ));
}

#[test]
fn qemu_args_virtio_blk_discard_and_cache_tuning() {
    let mut cfg = sample_config(Accel::Kvm, false);
    cfg.disk_discard = DiskDiscard::from_cli_str("ignore").expect("valid discard");
    cfg.disk_cache = DiskCache::from_cli_str("none").expect("valid cache");
    let args = build_qemu_args(&cfg).expect("valid tuned config must build");
    assert!(has_flag_pair(
        &args,
        "-drive",
        "file=/tmp/arm-mac-kvm/instances/ci-macos-01/overlay.qcow2,if=none,id=root,format=qcow2,discard=ignore,cache=none,file.locking=off"
    ));

    cfg.disk_discard = DiskDiscard::from_cli_str("unmap").expect("valid discard");
    cfg.disk_cache = DiskCache::from_cli_str("unsafe").expect("valid cache");
    let args_unsafe = build_qemu_args(&cfg).expect("unsafe cache config must build");
    assert!(has_flag_pair(
        &args_unsafe,
        "-drive",
        "file=/tmp/arm-mac-kvm/instances/ci-macos-01/overlay.qcow2,if=none,id=root,format=qcow2,discard=unmap,cache=unsafe,file.locking=off"
    ));

    assert!(matches!(
        DiskDiscard::from_cli_str("bogus"),
        Err(QemuArgError::InvalidDiskDiscard(_))
    ));
    assert!(matches!(
        DiskCache::from_cli_str("directsync"),
        Err(QemuArgError::InvalidDiskCache(_))
    ));
}

#[test]
fn qemu_args_loopback_multi_port_forward_and_validation() {
    let mut cfg = sample_config(Accel::Kvm, false);
    cfg.port_forwards = vec![
        PortForward::from_cli_str("8080:8080").expect("valid 8080:8080"),
        PortForward::from_cli_str("3000:3001").expect("valid 3000:3001"),
    ];
    let args = build_qemu_args(&cfg).expect("valid multi-port forward config must build");
    assert!(has_flag_pair(
        &args,
        "-netdev",
        "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=tcp:127.0.0.1:3000-:3001"
    ));
    assert!(!args.join(" ").contains("0.0.0.0"));

    // Reject port 0.
    assert!(matches!(
        PortForward::from_cli_str("0:8080"),
        Err(QemuArgError::InvalidPortForward(_))
    ));
    assert!(matches!(
        PortForward::from_cli_str("8080:0"),
        Err(QemuArgError::InvalidPortForward(_))
    ));
    assert!(matches!(
        PortForward::from_cli_str("8080"),
        Err(QemuArgError::InvalidPortForward(_))
    ));

    // Reject duplicate host port.
    let mut dup = sample_config(Accel::Kvm, false);
    dup.port_forwards = vec![
        PortForward {
            host_port: 8080,
            guest_port: 8080,
        },
        PortForward {
            host_port: 8080,
            guest_port: 9090,
        },
    ];
    assert_eq!(
        build_qemu_args(&dup),
        Err(QemuArgError::DuplicateHostPort(8080))
    );

    // Reject collision with --ssh-port.
    let mut ssh_col = sample_config(Accel::Kvm, false);
    ssh_col.ssh_port = 2222;
    ssh_col.port_forwards = vec![PortForward {
        host_port: 2222,
        guest_port: 8080,
    }];
    assert_eq!(
        build_qemu_args(&ssh_col),
        Err(QemuArgError::PortForwardSshCollision(2222))
    );
}
