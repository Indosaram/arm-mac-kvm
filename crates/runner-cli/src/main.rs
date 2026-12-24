// SPDX-License-Identifier: MIT OR Apache-2.0

//! `arm-mac-kvm` headless ARM64 macOS KVM runner CLI entry point.

use std::env;
use std::path::PathBuf;
use std::process::{self, ExitCode};

use runner_cli::import::{
    HostXlatePolicy, ImportError, ImportRequest, XlateStatus, default_state_dir, import_image,
};
use runner_cli::restore::{
    DEFAULT_REIMS_RESTORE_BIN, RestoreError, RestoreRequest, XlateMode, restore_ipsw,
};

fn print_root_usage() {
    println!(
        "Usage: {} <subcommand> [options]\n\n\
         Subcommands:\n  \
           import    Import a Mac Virtualization.framework disk + aux image into the base image store\n  \
           restore   Restore a macOS IPSW into a read-only base image with pre-seal xlate and SSH bootstrap\n\n\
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
                    RestoreError::InvalidArgument("--reims-restore-bin requires a value".to_string())
                })?;
                reims_restore_bin = PathBuf::from(val);
            }
            "--host-xlate-policy" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    RestoreError::InvalidArgument("--host-xlate-policy requires a value".to_string())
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
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_root_usage();
            ExitCode::FAILURE
        }
    }
}
