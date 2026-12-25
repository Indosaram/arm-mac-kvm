// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for headless `qemu-system-aarch64 -M vmapple` argument generation.

use std::path::PathBuf;

use runner_cli::qemu::{
    Accel, DEFAULT_VSOCK_GUEST_CID, LOOPBACK_IPV4, QemuArgError, QemuLaunchConfig, build_qemu_args,
};

fn sample_config(accel: Accel, probe_vsock: bool) -> QemuLaunchConfig {
    QemuLaunchConfig {
        instance_name: "ci-macos-01".to_string(),
        instance_dir: PathBuf::from("/tmp/arm-mac-kvm/instances/ci-macos-01"),
        root_disk_overlay: PathBuf::from("/tmp/arm-mac-kvm/instances/ci-macos-01/overlay.qcow2"),
        aux_image: PathBuf::from("/tmp/arm-mac-kvm/instances/ci-macos-01/aux.img"),
        ambrosia_config: PathBuf::from(
            "/tmp/arm-mac-kvm/instances/ci-macos-01/ambrosia-config.toml",
        ),
        cpus: 4,
        mem_gb: 8,
        accel,
        ssh_bind_host: LOOPBACK_IPV4.to_string(),
        ssh_port: 2222,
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

    // Machine & accelerator
    assert!(has_flag_pair(&args, "-M", "vmapple"));
    assert!(has_flag_pair(&args, "-accel", "kvm"));
    assert!(has_flag_pair(&args, "-cpu", "host"));
    assert!(has_flag_pair(&args, "-smp", "4"));
    assert!(has_flag_pair(&args, "-m", "8G"));

    // Headless display, PL011 serial log, and Unix monitor socket
    assert!(has_flag_pair(&args, "-display", "none"));
    assert!(
        args.windows(2).any(|w| w[0] == "-serial"
            && w[1] == "file:/tmp/arm-mac-kvm/instances/ci-macos-01/console.log")
    );
    assert!(args.windows(2).any(|w| {
        w[0] == "-monitor"
            && w[1] == "unix:/tmp/arm-mac-kvm/instances/ci-macos-01/qmp.sock,server,nowait"
    }));

    // Apple vmapple required platform devices
    assert!(args.iter().any(|a| a.starts_with("vmapple-cfg,")));
    assert!(args.iter().any(|a| a == "vmapple-aes"));
    assert!(args.iter().any(|a| a == "vmapple-bdif,drive=aux"));
    assert!(
        args.iter()
            .any(|a| a == "vmapple-virtio-blk-pci,drive=root,variant=root")
    );
    assert!(
        args.iter()
            .any(|a| a == "vmapple-virtio-blk-pci,drive=aux,variant=aux")
    );

    // Loopback-only SSH forwarding
    assert!(has_flag_pair(
        &args,
        "-netdev",
        "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22"
    ));
    assert!(has_flag_pair(
        &args,
        "-device",
        "virtio-net-pci,netdev=net0"
    ));

    // Optional vsock omitted by default
    assert!(!joined.contains("vhost-vsock-pci"));

    // Forbidden headless / security flags MUST NOT appear
    let lower = joined.to_ascii_lowercase();
    assert!(!args.iter().any(|a| a == "-nographic"));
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
    assert!(has_flag_pair(&args, "-cpu", "max"));
    assert!(has_flag_pair(
        &args,
        "-device",
        "vhost-vsock-pci,guest-cid=3"
    ));
    assert!(!args.iter().any(|a| a == "-nographic"));
    assert!(!joined.to_ascii_lowercase().contains("reims-vgpu"));
    assert!(!joined.to_ascii_lowercase().contains("vulkan"));
    assert!(!joined.contains("0.0.0.0"));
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
}
