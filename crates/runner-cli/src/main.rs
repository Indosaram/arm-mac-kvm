// SPDX-License-Identifier: MIT OR Apache-2.0

//! `arm-mac-kvm` headless ARM64 macOS KVM runner CLI entry point.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{self, ExitCode};
use std::time::Duration;

use runner_cli::control::{
    ControlError, DEFAULT_SCP_BIN, DEFAULT_SSH_BIN, DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
    DEFAULT_SSH_USER, DEFAULT_WAIT_POLL_MS, DEFAULT_WAIT_PROBE_TIMEOUT_SECS,
    DEFAULT_WAIT_TIMEOUT_SECS, ExecRequest, LogsRequest, SshRequest, SyncDirection, SyncRequest,
    WaitReadyRequest, exec_command, follow_logs, run_ssh_session, sync_files, wait_ready,
};
use runner_cli::import::{
    HostXlatePolicy, ImportError, ImportRequest, XlateStatus, default_state_dir, import_image,
};
use runner_cli::lifecycle::{
    DEFAULT_CPUS, DEFAULT_MEM_GB, DestroyRequest, GcRequest, LifecycleError, ResetRequest,
    UpRequest, destroy_instance, format_gc_json, format_gc_table, format_status_json,
    format_status_table, gc_instances, list_instances, plan_qemu_launch_args, reset_instance,
    up_instance,
};
use runner_cli::qemu::{
    Accel, DEFAULT_QEMU_BIN, DEFAULT_QEMU_IMG_BIN, DiskCache, DiskDiscard, PortForward,
};
use runner_cli::restore::{
    DEFAULT_REIMS_RESTORE_BIN, RestoreError, RestoreRequest, XlateMode, restore_ipsw,
};

fn print_root_usage() {
    println!(
        "Usage: {} <subcommand> [options]\n\n\
         Subcommands:\n  \
           import      Import a Mac Virtualization.framework disk + aux image into the base image store\n  \
           restore     Restore a macOS IPSW into a read-only base image with pre-seal xlate and SSH bootstrap\n  \
           up          Launch an ephemeral CoW headless ARM64 macOS VM instance\n  \
           status      List VM instances and their live process/SSH status\n  \
           destroy     Shut down a VM instance and remove its CoW overlay without touching base images\n  \
           gc          Clean up stale QEMU PIDs and sockets (or prune dead instance directories)\n  \
           reset       Reset a stopped VM instance to a clean 1-level overlay and fresh aux.img\n  \
           wait-ready  Wait for loopback SSH readiness while fast-failing on guest kernel panics\n  \
           ssh         Open an interactive loopback SSH session into a running VM\n  \
           exec        Run a command in a running VM over loopback SSH with exact exit-code parity\n  \
           sync        Transfer files or directories between host and guest over loopback SSH\n  \
           logs        Read or stream a VM's PL011 serial console.log (plain text or structured JSON)\n\n\
         Run `{} <subcommand> --help` for subcommand options.",
        runner_cli::binary_name(),
        runner_cli::binary_name(),
    );
}

fn print_import_usage() {
    println!(
        "Usage: {} import --disk <disk.img> --aux <aux.img> --ecid <hex> --name <base-image> [options]\n\n\
         Required:\n  \
           --disk <path>                    Path to raw or qcow2 macOS disk image\n  \
           --aux <path>                     Path to Virtualization.framework aux.img\n  \
           --ecid <hex>                     64-bit hexadecimal ECID (e.g. 0x0123456789abcdef)\n  \
           --name <base-image>              Safe base image name (stored under <state-dir>/images/<name>/)\n\n\
         Options:\n  \
           --ssh-pubkey <path>              Optional OpenSSH public key (.pub) to validate and record\n  \
           --xlate-status <status>          pre-translated | untranslated (default: untranslated)\n  \
           --state-dir <dir>                Override base image state directory\n  \
           --host-xlate-policy <policy>     apple-silicon | arm64-pac-allowlisted | arm64-xlate-required\n  \
           --allow-deep-backing             Allow importing QCOW2 images with backing chain depth > 1\n  \
           --qemu-img-bin <path>            Override qemu-img binary for backing-chain inspection\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_import_cli(args: &[String]) -> Result<(), ImportError> {
    let mut disk_path: Option<PathBuf> = None;
    let mut aux_path: Option<PathBuf> = None;
    let mut ecid: Option<String> = None;
    let mut name: Option<String> = None;
    let mut ssh_pubkey_path: Option<PathBuf> = None;
    let mut xlate_status = XlateStatus::Untranslated;
    let mut state_dir: Option<PathBuf> = None;
    let mut host_xlate_policy: Option<HostXlatePolicy> = None;
    let mut allow_deep_backing = false;
    let mut qemu_img_bin: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_import_usage();
                process::exit(0);
            }
            "--disk" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--disk requires a value".to_string())
                })?;
                disk_path = Some(PathBuf::from(val));
            }
            "--aux" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--aux requires a value".to_string())
                })?;
                aux_path = Some(PathBuf::from(val));
            }
            "--ecid" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--ecid requires a value".to_string())
                })?;
                ecid = Some(val.clone());
            }
            "--name" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--name requires a value".to_string())
                })?;
                name = Some(val.clone());
            }
            "--ssh-pubkey" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--ssh-pubkey requires a value".to_string())
                })?;
                ssh_pubkey_path = Some(PathBuf::from(val));
            }
            "--xlate-status" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--xlate-status requires a value".to_string())
                })?;
                xlate_status = XlateStatus::from_cli_str(val)?;
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            "--host-xlate-policy" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--host-xlate-policy requires a value".to_string())
                })?;
                host_xlate_policy = Some(HostXlatePolicy::from_cli_str(val)?);
            }
            "--allow-deep-backing" => {
                allow_deep_backing = true;
            }
            "--qemu-img-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ImportError::InvalidArgument("--qemu-img-bin requires a value".to_string())
                })?;
                qemu_img_bin = Some(PathBuf::from(val));
            }
            other => {
                return Err(ImportError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let resolved_policy = match host_xlate_policy {
        Some(policy) => policy,
        None => match env::var("ARM_MAC_KVM_HOST_XLATE_POLICY") {
            Ok(raw) if !raw.trim().is_empty() => HostXlatePolicy::from_cli_str(&raw)?,
            _ => HostXlatePolicy::conservative_default(),
        },
    };

    let req = ImportRequest {
        disk_path: disk_path.ok_or_else(|| {
            ImportError::InvalidArgument("missing required flag --disk".to_string())
        })?,
        aux_path: aux_path.ok_or_else(|| {
            ImportError::InvalidArgument("missing required flag --aux".to_string())
        })?,
        ecid: ecid.ok_or_else(|| {
            ImportError::InvalidArgument("missing required flag --ecid".to_string())
        })?,
        name: name.ok_or_else(|| {
            ImportError::InvalidArgument("missing required flag --name".to_string())
        })?,
        ssh_pubkey_path,
        xlate_status,
        host_xlate_policy: resolved_policy,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        allow_deep_backing,
        qemu_img_bin,
    };

    let imported = import_image(&req)?;
    println!(
        "Imported base image '{}' (format={}, ecid={}, xlate_status={}, ssv_bypass={}) -> {}",
        imported.metadata.name,
        imported.metadata.disk_format,
        imported.metadata.ecid,
        imported.metadata.xlate_status,
        imported.metadata.ssv_bypass,
        imported.image_dir.display(),
    );
    Ok(())
}

fn print_restore_usage() {
    println!(
        "Usage: {} restore --ipsw <file.ipsw> --name <base-image> [options]\n\n\
         Required:\n  \
           --ipsw <path>                    Path to macOS IPSW archive\n  \
           --name <base-image>              Safe base image name (stored under <state-dir>/images/<name>/)\n\n\
         Options:\n  \
           --xlate <mode>                   auto | force | off (default: auto)\n  \
           --ssh-pubkey <path>              Optional OpenSSH public key (.pub) for SSH bootstrap\n  \
           --pl011-socket <path>            Optional PL011 Unix serial socket path for single-user SSH bootstrap\n  \
           --state-dir <dir>                Override base image state directory\n  \
           --reims-restore-bin <path>       Path to external reims-restore binary (default: {DEFAULT_REIMS_RESTORE_BIN})\n  \
           --host-xlate-policy <policy>     apple-silicon | arm64-pac-allowlisted | arm64-xlate-required\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_restore_cli(args: &[String]) -> Result<(), RestoreError> {
    let mut ipsw_path: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut xlate_mode = XlateMode::Auto;
    let mut ssh_pubkey_path: Option<PathBuf> = None;
    let mut pl011_socket_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut reims_restore_bin = PathBuf::from(DEFAULT_REIMS_RESTORE_BIN);
    let mut host_xlate_policy: Option<HostXlatePolicy> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_restore_usage();
                process::exit(0);
            }
            "--ipsw" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--ipsw requires a value".to_string())
                })?;
                ipsw_path = Some(PathBuf::from(val));
            }
            "--name" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--name requires a value".to_string())
                })?;
                name = Some(val.clone());
            }
            "--xlate" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--xlate requires a value".to_string())
                })?;
                xlate_mode = XlateMode::from_cli_str(val)?;
            }
            "--ssh-pubkey" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--ssh-pubkey requires a value".to_string())
                })?;
                ssh_pubkey_path = Some(PathBuf::from(val));
            }
            "--pl011-socket" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--pl011-socket requires a value".to_string())
                })?;
                pl011_socket_path = Some(PathBuf::from(val));
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            "--reims-restore-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument(
                        "--reims-restore-bin requires a value".to_string(),
                    )
                })?;
                reims_restore_bin = PathBuf::from(val);
            }
            "--host-xlate-policy" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument(
                        "--host-xlate-policy requires a value".to_string(),
                    )
                })?;
                host_xlate_policy = Some(
                    HostXlatePolicy::from_cli_str(val)
                        .map_err(|e| RestoreError::InvalidArgument(e.to_string()))?,
                );
            }
            other => {
                return Err(RestoreError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let resolved_policy = match host_xlate_policy {
        Some(policy) => policy,
        None => match env::var("ARM_MAC_KVM_HOST_XLATE_POLICY") {
            Ok(raw) if !raw.trim().is_empty() => HostXlatePolicy::from_cli_str(&raw)
                .map_err(|e| RestoreError::InvalidArgument(e.to_string()))?,
            _ => HostXlatePolicy::conservative_default(),
        },
    };

    let req = RestoreRequest {
        ipsw_path: ipsw_path.ok_or_else(|| {
            RestoreError::InvalidArgument("missing required flag --ipsw".to_string())
        })?,
        name: name.ok_or_else(|| {
            RestoreError::InvalidArgument("missing required flag --name".to_string())
        })?,
        xlate_mode,
        host_xlate_policy: resolved_policy,
        ssh_pubkey_path,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        reims_restore_bin,
        pl011_socket_path,
        provision_timeout: None,
    };

    let restored = restore_ipsw(&req)?;
    println!(
        "Restored base image '{}' (build={}, version={}, ecid={}, xlate_applied={}, ssv_bypass={}, ssh_provisioned={}) -> {}",
        restored.metadata.image_name,
        restored.metadata.build_id,
        restored.metadata.product_version,
        restored.metadata.ecid,
        restored.metadata.xlate_applied,
        restored.metadata.ssv_bypass,
        restored.metadata.ssh_provisioned,
        restored.image_dir.display(),
    );
    Ok(())
}

fn print_up_usage() {
    println!(
        "Usage: {} up --image <base> --name <vm> [options]\n\n\
         Required:\n  \
           --image <base>                   Name of read-only base image under <state-dir>/images/\n  \
           --name <vm>                      Safe VM instance name (stored under <state-dir>/instances/<vm>/)\n\n\
         Options:\n  \
           --cpus <N>                       vCPU count (default: {DEFAULT_CPUS})\n  \
           --mem-gb <M>                     Guest RAM in GiB (default: {DEFAULT_MEM_GB})\n  \
           --accel <kvm|tcg>                Accelerator mode (default: kvm)\n  \
           --xlate <auto|force|off>         xlate SSV/AMFI bypass mode (default: auto)\n  \
           --ssh-port <port>                Explicit 127.0.0.1 SSH host port (default: ephemeral)\n  \
           --port-forward <H:G>             Repeatable loopback-only TCP forward 127.0.0.1:H -> guest:G\n  \
           --discard <unmap|ignore>         Root virtio-blk discard mode (default: unmap)\n  \
           --disk-cache <mode>              Root virtio-blk cache mode: writeback|none|unsafe (default: writeback)\n  \
           --probe-vsock                    Attach optional vhost-vsock-pci diagnostic device\n  \
           --state-dir <dir>                Override state directory\n  \
           --qemu-bin <path>                Override QEMU binary (default: {DEFAULT_QEMU_BIN})\n  \
           --qemu-img-bin <path>            Override qemu-img binary (default: {DEFAULT_QEMU_IMG_BIN})\n  \
           --bios <path>                    Path to Ambrosia firmware binary (default: auto-resolved ambrosia.bin)\n  \
           --dry-run                        Print the resolved QEMU launch command without starting the VM\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_up_cli(args: &[String]) -> Result<(), LifecycleError> {
    let mut image: Option<String> = None;
    let mut name: Option<String> = None;
    let mut cpus = DEFAULT_CPUS;
    let mut mem_gb = DEFAULT_MEM_GB;
    let mut accel = Accel::Kvm;
    let mut xlate_mode = XlateMode::Auto;
    let mut ssh_port: Option<u16> = None;
    let mut port_forwards: Vec<PortForward> = Vec::new();
    let mut disk_discard = DiskDiscard::Unmap;
    let mut disk_cache = DiskCache::Writeback;
    let mut probe_vsock = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut qemu_bin = PathBuf::from(DEFAULT_QEMU_BIN);
    let mut qemu_img_bin = PathBuf::from(DEFAULT_QEMU_IMG_BIN);
    let mut bios_path: Option<PathBuf> = None;
    let mut dry_run = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_up_usage();
                process::exit(0);
            }
            "--image" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--image requires a value".to_string())
                })?;
                image = Some(val.clone());
            }
            "--name" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--name requires a value".to_string())
                })?;
                name = Some(val.clone());
            }
            "--cpus" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--cpus requires a value".to_string())
                })?;
                cpus = val.parse::<u32>().map_err(|_| {
                    LifecycleError::InvalidArgument(format!("invalid --cpus value '{val}'"))
                })?;
            }
            "--mem-gb" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--mem-gb requires a value".to_string())
                })?;
                mem_gb = val.parse::<u32>().map_err(|_| {
                    LifecycleError::InvalidArgument(format!("invalid --mem-gb value '{val}'"))
                })?;
            }
            "--accel" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--accel requires a value".to_string())
                })?;
                accel = Accel::from_cli_str(val)?;
            }
            "--xlate" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--xlate requires a value".to_string())
                })?;
                xlate_mode = XlateMode::from_cli_str(val)
                    .map_err(|e| LifecycleError::InvalidArgument(e.to_string()))?;
            }
            "--ssh-port" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--ssh-port requires a value".to_string())
                })?;
                let parsed = val.parse::<u16>().map_err(|_| {
                    LifecycleError::InvalidArgument(format!("invalid --ssh-port value '{val}'"))
                })?;
                ssh_port = Some(parsed);
            }
            "--port-forward" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--port-forward requires a value".to_string())
                })?;
                port_forwards.push(PortForward::from_cli_str(val)?);
            }
            "--discard" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--discard requires a value".to_string())
                })?;
                disk_discard = DiskDiscard::from_cli_str(val)?;
            }
            "--disk-cache" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--disk-cache requires a value".to_string())
                })?;
                disk_cache = DiskCache::from_cli_str(val)?;
            }
            "--probe-vsock" => {
                probe_vsock = true;
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            "--qemu-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--qemu-bin requires a value".to_string())
                })?;
                qemu_bin = PathBuf::from(val);
            }
            "--qemu-img-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--qemu-img-bin requires a value".to_string())
                })?;
                qemu_img_bin = PathBuf::from(val);
            }
            "--bios" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--bios requires a value".to_string())
                })?;
                bios_path = Some(PathBuf::from(val));
            }
            "--dry-run" => {
                dry_run = true;
            }
            other => {
                return Err(LifecycleError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let req = UpRequest {
        image: image.ok_or_else(|| {
            LifecycleError::InvalidArgument("missing required flag --image".to_string())
        })?,
        name: name.ok_or_else(|| {
            LifecycleError::InvalidArgument("missing required flag --name".to_string())
        })?,
        cpus,
        mem_gb,
        accel,
        xlate_mode,
        ssh_port,
        port_forwards,
        disk_discard,
        disk_cache,
        probe_vsock,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        qemu_bin,
        qemu_img_bin,
        bios_path,
        host_cntfrq_hz: None,
    };

    if dry_run {
        let qemu_args = plan_qemu_launch_args(&req)?;
        println!("{} {}", req.qemu_bin.display(), qemu_args.join(" "));
        return Ok(());
    }

    let launched = up_instance(&req)?;
    println!(
        "Started VM '{}' (image={}, accel={}, pid={}, ssh={}:{}, overlay={}ms) -> {}",
        launched.record.name,
        launched.record.base_image,
        launched.record.accel,
        launched
            .record
            .pid
            .map_or_else(|| "-".to_string(), |p| p.to_string()),
        launched.record.ssh_host,
        launched.record.ssh_port,
        launched.overlay_elapsed_ms,
        launched.record.instance_dir.display(),
    );
    Ok(())
}

fn print_status_usage() {
    println!(
        "Usage: {} status [options]\n\n\
         Options:\n  \
           --json                           Emit machine-readable JSON output\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_status_cli(args: &[String]) -> Result<(), LifecycleError> {
    let mut json = false;
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_status_usage();
                process::exit(0);
            }
            "--json" => {
                json = true;
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other => {
                return Err(LifecycleError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let instances = list_instances(&state_dir.unwrap_or_else(default_state_dir))?;
    if json {
        print!("{}", format_status_json(&instances));
    } else {
        print!("{}", format_status_table(&instances));
    }
    Ok(())
}

fn print_destroy_usage() {
    println!(
        "Usage: {} destroy <vm> [options]\n\n\
         Options:\n  \
           --force                          Escalate quickly to SIGKILL if QEMU does not exit\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_destroy_cli(args: &[String]) -> Result<(), LifecycleError> {
    let mut name: Option<String> = None;
    let mut force = false;
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_destroy_usage();
                process::exit(0);
            }
            "--force" => {
                force = true;
            }
            "--name" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--name requires a value".to_string())
                })?;
                name = Some(val.clone());
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_string());
            }
            other => {
                return Err(LifecycleError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let vm_name = name.ok_or_else(|| {
        LifecycleError::InvalidArgument("missing required VM name: destroy <vm>".to_string())
    })?;
    let req = DestroyRequest::new(vm_name, state_dir.unwrap_or_else(default_state_dir), force);
    let destroyed = destroy_instance(&req)?;
    println!(
        "Destroyed VM '{}' (pid={}, graceful={}, forced_kill={})",
        destroyed.name,
        destroyed
            .pid
            .map_or_else(|| "-".to_string(), |p| p.to_string()),
        destroyed.terminated_gracefully,
        destroyed.forced_kill,
    );
    Ok(())
}

fn print_wait_ready_usage() {
    println!(
        "Usage: {} wait-ready <vm> [options]\n\n\
         Options:\n  \
           --timeout <secs>                 Maximum seconds to wait for SSH banner (default: {DEFAULT_WAIT_TIMEOUT_SECS})\n  \
           --probe-timeout <secs>           Per-probe TCP connect + SSH banner timeout in seconds (default: {DEFAULT_WAIT_PROBE_TIMEOUT_SECS})\n  \
           --poll-ms <ms>                   Poll interval in milliseconds (default: {DEFAULT_WAIT_POLL_MS})\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_wait_ready_cli(args: &[String]) -> Result<(), ControlError> {
    let mut vm: Option<String> = None;
    let mut timeout_secs = DEFAULT_WAIT_TIMEOUT_SECS;
    let mut probe_timeout_secs = DEFAULT_WAIT_PROBE_TIMEOUT_SECS;
    let mut poll_ms = DEFAULT_WAIT_POLL_MS;
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_wait_ready_usage();
                process::exit(0);
            }
            "--timeout" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--timeout requires a value".to_string())
                })?;
                timeout_secs = val.parse::<u64>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --timeout value '{val}'"))
                })?;
            }
            "--probe-timeout" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--probe-timeout requires a value".to_string())
                })?;
                probe_timeout_secs = val.parse::<u64>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --probe-timeout value '{val}'"))
                })?;
                if probe_timeout_secs == 0 {
                    return Err(ControlError::InvalidArgument(
                        "--probe-timeout must be >= 1".to_string(),
                    ));
                }
            }
            "--poll-ms" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--poll-ms requires a value".to_string())
                })?;
                poll_ms = val.parse::<u64>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --poll-ms value '{val}'"))
                })?;
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && vm.is_none() => {
                vm = Some(other.to_string());
            }
            other => {
                return Err(ControlError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let vm_name = vm.ok_or_else(|| {
        ControlError::InvalidArgument("missing required VM name: wait-ready <vm>".to_string())
    })?;
    let req = WaitReadyRequest {
        vm: vm_name,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        timeout: Duration::from_secs(timeout_secs),
        probe_timeout: Duration::from_secs(probe_timeout_secs),
        poll_interval: Duration::from_millis(poll_ms),
    };
    let ready = wait_ready(&req)?;
    println!(
        "VM '{}' ready on {}:{} ({}ms, banner={})",
        ready.vm, ready.ssh_host, ready.ssh_port, ready.elapsed_ms, ready.banner
    );
    Ok(())
}

fn print_ssh_usage() {
    println!(
        "Usage: {} ssh <vm> [options]\n\n\
         Options:\n  \
           --user <user>                    Guest SSH username (default: {DEFAULT_SSH_USER})\n  \
           --identity <key>                 Path to SSH private key (-i)\n  \
           --timeout <secs>                 SSH ConnectTimeout in seconds (default: {DEFAULT_SSH_CONNECT_TIMEOUT_SECS})\n  \
           --ssh-bin <path>                 Override ssh binary (default: {DEFAULT_SSH_BIN})\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_ssh_cli(args: &[String]) -> Result<i32, ControlError> {
    let mut vm: Option<String> = None;
    let mut user = DEFAULT_SSH_USER.to_string();
    let mut identity: Option<PathBuf> = None;
    let mut timeout_secs = DEFAULT_SSH_CONNECT_TIMEOUT_SECS;
    let mut ssh_bin = PathBuf::from(DEFAULT_SSH_BIN);
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_ssh_usage();
                process::exit(0);
            }
            "--user" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--user requires a value".to_string())
                })?;
                user = val.clone();
            }
            "--identity" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--identity requires a value".to_string())
                })?;
                identity = Some(PathBuf::from(val));
            }
            "--timeout" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--timeout requires a value".to_string())
                })?;
                timeout_secs = val.parse::<u64>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --timeout value '{val}'"))
                })?;
            }
            "--ssh-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--ssh-bin requires a value".to_string())
                })?;
                ssh_bin = PathBuf::from(val);
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && vm.is_none() => {
                vm = Some(other.to_string());
            }
            other => {
                return Err(ControlError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let vm_name = vm.ok_or_else(|| {
        ControlError::InvalidArgument("missing required VM name: ssh <vm>".to_string())
    })?;
    let req = SshRequest {
        vm: vm_name,
        user,
        identity,
        connect_timeout_secs: timeout_secs,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        ssh_bin,
    };
    run_ssh_session(&req)
}

fn print_exec_usage() {
    println!(
        "Usage: {} exec <vm> [options] -- <cmd...>\n\n\
         Options:\n  \
           --user <user>                    Guest SSH username (default: {DEFAULT_SSH_USER})\n  \
           --identity <key>                 Path to SSH private key (-i)\n  \
           --timeout <secs>                 SSH ConnectTimeout in seconds (default: {DEFAULT_SSH_CONNECT_TIMEOUT_SECS})\n  \
           --probe-vsock                    Report optional vhost-vsock-pci status without altering SSH transport\n  \
           --ssh-bin <path>                 Override ssh binary (default: {DEFAULT_SSH_BIN})\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_exec_cli(args: &[String]) -> Result<i32, ControlError> {
    let mut vm: Option<String> = None;
    let mut user = DEFAULT_SSH_USER.to_string();
    let mut identity: Option<PathBuf> = None;
    let mut timeout_secs = DEFAULT_SSH_CONNECT_TIMEOUT_SECS;
    let mut probe_vsock = false;
    let mut ssh_bin = PathBuf::from(DEFAULT_SSH_BIN);
    let mut state_dir: Option<PathBuf> = None;
    let mut command: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_exec_usage();
                process::exit(0);
            }
            "--" => {
                command.extend(args[idx + 1..].iter().cloned());
                break;
            }
            "--user" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--user requires a value".to_string())
                })?;
                user = val.clone();
            }
            "--identity" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--identity requires a value".to_string())
                })?;
                identity = Some(PathBuf::from(val));
            }
            "--timeout" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--timeout requires a value".to_string())
                })?;
                timeout_secs = val.parse::<u64>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --timeout value '{val}'"))
                })?;
            }
            "--probe-vsock" => {
                probe_vsock = true;
            }
            "--ssh-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--ssh-bin requires a value".to_string())
                })?;
                ssh_bin = PathBuf::from(val);
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && vm.is_none() => {
                vm = Some(other.to_string());
            }
            other => {
                return Err(ControlError::InvalidArgument(format!(
                    "unknown option '{other}' (use `--` before remote command)"
                )));
            }
        }
        idx += 1;
    }

    let vm_name = vm.ok_or_else(|| {
        ControlError::InvalidArgument(
            "missing required VM name: exec <vm> [options] -- <cmd...>".to_string(),
        )
    })?;
    let req = ExecRequest {
        vm: vm_name,
        user,
        identity,
        timeout_secs,
        probe_vsock,
        command,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        ssh_bin,
    };

    let result = exec_command(&req)?;
    if let Some(vsock) = &result.vsock_probe {
        eprintln!("[vsock-probe] {}", vsock.status);
    }
    if !result.stdout.is_empty() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(result.stdout.as_bytes());
        let _ = out.flush();
    }
    if !result.stderr.is_empty() {
        let mut err = io::stderr().lock();
        let _ = err.write_all(result.stderr.as_bytes());
        let _ = err.flush();
    }
    Ok(result.exit_code)
}

fn print_logs_usage() {
    println!(
        "Usage: {} logs <vm> [options]\n\n\
         Options:\n  \
           --follow                         Stream new console.log output until VM stops\n  \
           --json                           Emit structured JSON output with panic detection\n  \
           --tail <n>                       Show only the last N lines\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_logs_cli(args: &[String]) -> Result<(), ControlError> {
    let mut vm: Option<String> = None;
    let mut follow = false;
    let mut json = false;
    let mut tail: Option<usize> = None;
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_logs_usage();
                process::exit(0);
            }
            "--follow" => {
                follow = true;
            }
            "--json" => {
                json = true;
            }
            "--tail" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--tail requires a value".to_string())
                })?;
                let parsed = val.parse::<usize>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --tail value '{val}'"))
                })?;
                tail = Some(parsed);
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && vm.is_none() => {
                vm = Some(other.to_string());
            }
            other => {
                return Err(ControlError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let vm_name = vm.ok_or_else(|| {
        ControlError::InvalidArgument("missing required VM name: logs <vm>".to_string())
    })?;
    let mut req = LogsRequest::new(vm_name, state_dir.unwrap_or_else(default_state_dir));
    req.follow = follow;
    req.json = json;
    req.tail = tail;

    let mut stdout = io::stdout().lock();
    let _ = follow_logs(&req, &mut stdout)?;
    Ok(())
}

fn print_gc_usage() {
    println!(
        "Usage: {} gc [options]\n\n\
         Options:\n  \
           --prune                          Remove dead instance directories completely\n  \
           --json                           Emit machine-readable JSON output\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_gc_cli(args: &[String]) -> Result<(), LifecycleError> {
    let mut prune = false;
    let mut json = false;
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_gc_usage();
                process::exit(0);
            }
            "--prune" => {
                prune = true;
            }
            "--json" => {
                json = true;
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other => {
                return Err(LifecycleError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let req = GcRequest::new(state_dir.unwrap_or_else(default_state_dir), prune);
    let report = gc_instances(&req)?;
    if json {
        print!("{}", format_gc_json(&report));
    } else {
        print!("{}", format_gc_table(&report));
    }
    Ok(())
}

fn print_reset_usage() {
    println!(
        "Usage: {} reset <vm> [options]\n\n\
         Options:\n  \
           --state-dir <dir>                Override state directory\n  \
           --qemu-img-bin <path>            Override qemu-img binary (default: {DEFAULT_QEMU_IMG_BIN})\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_reset_cli(args: &[String]) -> Result<(), LifecycleError> {
    let mut name: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut qemu_img_bin = PathBuf::from(DEFAULT_QEMU_IMG_BIN);

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_reset_usage();
                process::exit(0);
            }
            "--name" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--name requires a value".to_string())
                })?;
                name = Some(val.clone());
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            "--qemu-img-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    LifecycleError::InvalidArgument("--qemu-img-bin requires a value".to_string())
                })?;
                qemu_img_bin = PathBuf::from(val);
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_string());
            }
            other => {
                return Err(LifecycleError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let vm_name = name.ok_or_else(|| {
        LifecycleError::InvalidArgument("missing required VM name: reset <vm>".to_string())
    })?;
    let req = ResetRequest {
        name: vm_name,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        qemu_img_bin,
    };
    let res = reset_instance(&req)?;
    println!(
        "Reset VM '{}' to clean 1-level overlay from '{}' ({}ms) -> {}",
        res.name,
        res.base_image,
        res.elapsed_ms,
        res.overlay_disk.display(),
    );
    Ok(())
}

fn print_sync_usage() {
    println!(
        "Usage: {} sync <vm> <local_path> <remote_path> [options]\n\n\
         Options:\n  \
           --direction <push|pull>          Transfer direction: push (host->guest, default) or pull (guest->host)\n  \
           --user <user>                    Guest SSH username (default: {DEFAULT_SSH_USER})\n  \
           --identity <key>                 Path to SSH private key (-i)\n  \
           --timeout <secs>                 SSH ConnectTimeout in seconds (default: {DEFAULT_SSH_CONNECT_TIMEOUT_SECS})\n  \
           --scp-bin <path>                 Override scp binary (default: {DEFAULT_SCP_BIN})\n  \
           --state-dir <dir>                Override state directory\n  \
           -h, --help                       Show this help message",
        runner_cli::binary_name(),
    );
}

fn run_sync_cli(args: &[String]) -> Result<i32, ControlError> {
    let mut positional: Vec<String> = Vec::new();
    let mut direction = SyncDirection::Push;
    let mut user = DEFAULT_SSH_USER.to_string();
    let mut identity: Option<PathBuf> = None;
    let mut timeout_secs = DEFAULT_SSH_CONNECT_TIMEOUT_SECS;
    let mut scp_bin = PathBuf::from(DEFAULT_SCP_BIN);
    let mut state_dir: Option<PathBuf> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_sync_usage();
                process::exit(0);
            }
            "--direction" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--direction requires a value".to_string())
                })?;
                direction = SyncDirection::from_cli_str(val)?;
            }
            "--user" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--user requires a value".to_string())
                })?;
                user = val.clone();
            }
            "--identity" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--identity requires a value".to_string())
                })?;
                identity = Some(PathBuf::from(val));
            }
            "--timeout" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--timeout requires a value".to_string())
                })?;
                timeout_secs = val.parse::<u64>().map_err(|_| {
                    ControlError::InvalidArgument(format!("invalid --timeout value '{val}'"))
                })?;
            }
            "--scp-bin" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--scp-bin requires a value".to_string())
                })?;
                scp_bin = PathBuf::from(val);
            }
            "--state-dir" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    ControlError::InvalidArgument("--state-dir requires a value".to_string())
                })?;
                state_dir = Some(PathBuf::from(val));
            }
            other if !other.starts_with('-') && positional.len() < 3 => {
                positional.push(other.to_string());
            }
            other => {
                return Err(ControlError::InvalidArgument(format!(
                    "unknown option '{other}'"
                )));
            }
        }
        idx += 1;
    }

    if positional.len() < 3 {
        return Err(ControlError::InvalidArgument(
            "usage: sync <vm> <local_path> <remote_path> [--direction push|pull]".to_string(),
        ));
    }

    let req = SyncRequest {
        vm: positional[0].clone(),
        local_path: PathBuf::from(&positional[1]),
        remote_path: positional[2].clone(),
        direction,
        user,
        identity,
        timeout_secs,
        state_dir: state_dir.unwrap_or_else(default_state_dir),
        scp_bin,
    };

    let result = sync_files(&req)?;
    if !result.stdout.is_empty() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(result.stdout.as_bytes());
        let _ = out.flush();
    }
    if !result.stderr.is_empty() {
        let mut err = io::stderr().lock();
        let _ = err.write_all(result.stderr.as_bytes());
        let _ = err.flush();
    }
    Ok(result.exit_code)
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(subcommand) = args.first().map(String::as_str) else {
        print_root_usage();
        return ExitCode::SUCCESS;
    };

    match subcommand {
        "-h" | "--help" => {
            print_root_usage();
            ExitCode::SUCCESS
        }
        "import" => match run_import_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                let code = u8::try_from(err.exit_code()).unwrap_or(1);
                ExitCode::from(code)
            }
        },
        "restore" => match run_restore_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "up" => match run_up_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "status" => match run_status_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "destroy" => match run_destroy_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "gc" => match run_gc_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "reset" => match run_reset_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "wait-ready" => match run_wait_ready_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "ssh" => match run_ssh_cli(&args[1..]) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "exec" => match run_exec_cli(&args[1..]) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "sync" => match run_sync_cli(&args[1..]) {
            Ok(code) => exit_code_from_i32(code),
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        "logs" => match run_logs_cli(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_root_usage();
            ExitCode::FAILURE
        }
    }
}
