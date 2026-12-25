// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for headless VM control plane (`wait-ready`, `ssh`, `exec`, and `logs`).

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use runner_cli::control::{
    ControlError, ExecRequest, LogsRequest, WaitReadyRequest, exec_command, follow_logs,
    load_instance_metadata, read_logs, wait_ready,
};
use runner_cli::lifecycle::InstanceState;

static TEST_NONCE: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let nonce = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "arm-mac-kvm-t14-{label}-{}-{ts}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn write_fake_instance(
    state_dir: &Path,
    vm_name: &str,
    ssh_host: &str,
    ssh_port: u16,
    state: &str,
    probe_vsock: bool,
    console_content: &str,
) -> PathBuf {
    let instance_dir = state_dir.join("instances").join(vm_name);
    fs::create_dir_all(&instance_dir).expect("create instance dir");

    let console_log = instance_dir.join("console.log");
    fs::write(&console_log, console_content).expect("write console.log");

    let json = format!(
        "{{\n  \"name\": \"{vm_name}\",\n  \"base_image\": \"macos-26-base\",\n  \"state\": \"{state}\",\n  \"state_history\": [\"creating\", \"{state}\"],\n  \"pid\": null,\n  \"ssh_host\": \"{ssh_host}\",\n  \"ssh_port\": {ssh_port},\n  \"accel\": \"kvm\",\n  \"cpus\": 4,\n  \"mem_gb\": 8,\n  \"xlate_mode\": \"auto\",\n  \"probe_vsock\": {probe_vsock},\n  \"created_epoch_secs\": 1700000000,\n  \"instance_dir\": \"{}\",\n  \"console_log\": \"{}\",\n  \"qmp_socket\": \"{}\",\n  \"overlay_disk\": \"{}\",\n  \"aux_image\": \"{}\",\n  \"ambrosia_config\": \"{}\"\n}}\n",
        instance_dir.display(),
        console_log.display(),
        instance_dir.join("qmp.sock").display(),
        instance_dir.join("overlay.qcow2").display(),
        instance_dir.join("aux.img").display(),
        instance_dir.join("ambrosia-config.toml").display(),
    );
    fs::write(instance_dir.join("instance.json"), json).expect("write instance.json");
    instance_dir
}

fn write_mock_ssh_script(dir: &Path) -> PathBuf {
    let script_path = dir.join("mock-ssh.sh");
    let script = r#"#!/usr/bin/env bash
set -euo pipefail

have_batch=0
have_strict=0
have_known=0
have_timeout=0
have_loglevel=0
seen_port=""
seen_identity=""
seen_target=""
remote_cmd=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o)
      shift
      case "${1:-}" in
        BatchMode=yes) have_batch=1 ;;
        StrictHostKeyChecking=no) have_strict=1 ;;
        UserKnownHostsFile=/dev/null) have_known=1 ;;
        ConnectTimeout=*) have_timeout=1 ;;
        LogLevel=ERROR) have_loglevel=1 ;;
      esac
      shift
      ;;
    -p)
      shift
      seen_port="${1:-}"
      shift
      ;;
    -i)
      shift
      seen_identity="${1:-}"
      shift
      ;;
    *@*)
      seen_target="$1"
      shift
      remote_cmd=("$@")
      break
      ;;
    *)
      shift
      ;;
  esac
done

if [[ "${have_batch}" -ne 1 ]]; then
  echo "missing -o BatchMode=yes" >&2
  exit 91
fi
if [[ "${have_strict}" -ne 1 ]]; then
  echo "missing -o StrictHostKeyChecking=no" >&2
  exit 92
fi
if [[ "${have_known}" -ne 1 ]]; then
  echo "missing -o UserKnownHostsFile=/dev/null" >&2
  exit 93
fi
if [[ "${have_timeout}" -ne 1 ]]; then
  echo "missing -o ConnectTimeout=..." >&2
  exit 94
fi
if [[ "${have_loglevel}" -ne 1 ]]; then
  echo "missing -o LogLevel=ERROR" >&2
  exit 95
fi
if [[ "${seen_target}" != *"@127.0.0.1" ]]; then
  echo "unexpected non-loopback target: ${seen_target}" >&2
  exit 96
fi
if [[ -z "${seen_port}" ]]; then
  echo "missing -p <port>" >&2
  exit 97
fi

echo "target=${seen_target} port=${seen_port} identity=${seen_identity} cmd=${remote_cmd[*]}"
if [[ "${remote_cmd[0]:-}" == "exit-code" ]]; then
  code="${remote_cmd[1]:-0}"
  if [[ "${code}" -ne 0 ]]; then
    echo "remote-stderr-for-${code}" >&2
  fi
  exit "${code}"
fi
exit 0
"#;
    fs::write(&script_path, script).expect("write mock ssh script");
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))
        .expect("chmod +x mock ssh script");
    script_path
}

mod control_plane {
    use super::*;

    #[test]
    fn test_exec_exit_code_parity_and_ssh_options() {
        let root = unique_temp_dir("exec-parity");
        let state_dir = root.join("state");
        let ssh_bin = write_mock_ssh_script(&root);
        let identity_path = root.join("id_ed25519");
        fs::write(&identity_path, "mock-private-key-placeholder\n").expect("write identity");

        let ssh_port = 22442;
        write_fake_instance(
            &state_dir,
            "ci-vm",
            "127.0.0.1",
            ssh_port,
            "ready",
            true,
            "",
        );

        for expected_code in [0, 1, 42] {
            let mut req = ExecRequest::new(
                "ci-vm",
                vec!["exit-code".to_string(), expected_code.to_string()],
                state_dir.clone(),
            );
            req.user = "builder".to_string();
            req.identity = Some(identity_path.clone());
            req.timeout_secs = 7;
            req.probe_vsock = true;
            req.ssh_bin = ssh_bin.clone();

            let result = exec_command(&req).expect("exec_command should succeed");
            assert_eq!(
                result.exit_code, expected_code,
                "exec must propagate exact remote exit code {expected_code}"
            );
            assert!(
                result.stdout.contains("target=builder@127.0.0.1"),
                "stdout should confirm loopback target: {}",
                result.stdout
            );
            assert!(
                result.stdout.contains("port=22442"),
                "stdout should confirm forwarded port: {}",
                result.stdout
            );
            assert!(
                result
                    .ssh_args
                    .windows(2)
                    .any(|w| w == ["-o", "BatchMode=yes"]),
                "missing -o BatchMode=yes in {:?}",
                result.ssh_args
            );
            assert!(
                result
                    .ssh_args
                    .windows(2)
                    .any(|w| w == ["-o", "StrictHostKeyChecking=no"]),
                "missing -o StrictHostKeyChecking=no in {:?}",
                result.ssh_args
            );
            assert!(
                result
                    .ssh_args
                    .windows(2)
                    .any(|w| w == ["-o", "UserKnownHostsFile=/dev/null"]),
                "missing -o UserKnownHostsFile=/dev/null in {:?}",
                result.ssh_args
            );
            assert!(
                result
                    .ssh_args
                    .windows(2)
                    .any(|w| w == ["-o", "ConnectTimeout=7"]),
                "missing -o ConnectTimeout=7 in {:?}",
                result.ssh_args
            );
            assert!(
                result
                    .ssh_args
                    .windows(2)
                    .any(|w| w == ["-o", "LogLevel=ERROR"]),
                "missing -o LogLevel=ERROR in {:?}",
                result.ssh_args
            );
            assert!(
                result.ssh_args.windows(2).any(|w| w == ["-p", "22442"]),
                "missing -p 22442 in {:?}",
                result.ssh_args
            );

            let vsock = result
                .vsock_probe
                .expect("vsock_probe should be populated when --probe-vsock is set");
            assert!(vsock.requested);
            assert!(vsock.enabled_on_instance);

            if expected_code != 0 {
                assert!(
                    result
                        .stderr
                        .contains(&format!("remote-stderr-for-{expected_code}")),
                    "stderr should be captured verbatim: {}",
                    result.stderr
                );
            }
        }

        // Verify CLI binary `arm-mac-kvm exec` propagates exit code 42 verbatim from main.rs.
        let bin = env!("CARGO_BIN_EXE_arm-mac-kvm");
        let cli_output = Command::new(bin)
            .args([
                "exec",
                "ci-vm",
                "--user",
                "builder",
                "--identity",
                identity_path.to_str().expect("utf8 identity path"),
                "--timeout",
                "7",
                "--probe-vsock",
                "--ssh-bin",
                ssh_bin.to_str().expect("utf8 ssh bin"),
                "--state-dir",
                state_dir.to_str().expect("utf8 state dir"),
                "--",
                "exit-code",
                "42",
            ])
            .output()
            .expect("run arm-mac-kvm exec");
        assert_eq!(
            cli_output.status.code(),
            Some(42),
            "arm-mac-kvm exec CLI must exit with exact remote code 42 (stderr={})",
            String::from_utf8_lossy(&cli_output.stderr)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wait_ready_succeeds_on_loopback_ssh_banner() {
        let root = unique_temp_dir("wait-ready-ok");
        let state_dir = root.join("state");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("local addr").port();

        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
                let _ = stream.flush();
            }
        });

        write_fake_instance(
            &state_dir,
            "ready-vm",
            "127.0.0.1",
            port,
            "booting",
            false,
            "AppleARMPE: booting macOS kernel\nlaunchd: starting sshd\n",
        );

        let start = Instant::now();
        let req = WaitReadyRequest {
            vm: "ready-vm".to_string(),
            state_dir: state_dir.clone(),
            timeout: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(50),
        };
        let report = wait_ready(&req).expect("wait_ready should succeed on SSH-2.0 banner");
        let elapsed = start.elapsed();

        server.join().expect("join mock ssh server");

        assert_eq!(report.vm, "ready-vm");
        assert_eq!(report.ssh_host, "127.0.0.1");
        assert_eq!(report.ssh_port, port);
        assert_eq!(report.banner, "SSH-2.0-OpenSSH_9.9");
        assert!(
            elapsed < Duration::from_secs(2),
            "wait_ready should complete rapidly once banner is available (took {elapsed:?})"
        );

        let updated = load_instance_metadata(&state_dir, "ready-vm").expect("reload metadata");
        assert_eq!(updated.state, InstanceState::Ready);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wait_ready_fast_fails_on_kernel_panic() {
        let root = unique_temp_dir("wait-ready-panic");
        let state_dir = root.join("state");

        // Allocate an unused loopback port (drop immediately so TCP connect refuses).
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind temp port");
            l.local_addr().expect("local addr").port()
        };

        // Case 1: `panic(cpu` marker in console.log must fast-fail in < 2s (NOT 30s).
        write_fake_instance(
            &state_dir,
            "panic-vm",
            "127.0.0.1",
            closed_port,
            "booting",
            false,
            "Booting kernel...\npanic(cpu 0 caller 0xfffffe0012345678): AppleARMPE\nDebugger message: panic\n",
        );

        let start = Instant::now();
        let req = WaitReadyRequest {
            vm: "panic-vm".to_string(),
            state_dir: state_dir.clone(),
            timeout: Duration::from_secs(30),
            probe_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(100),
        };
        let err = wait_ready(&req).expect_err("wait_ready must fail immediately on panic(cpu");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "panic(cpu must fast-fail in < 2s, took {elapsed:?}"
        );
        match err {
            ControlError::GuestKernelPanic {
                vm,
                marker,
                excerpt,
                ..
            } => {
                assert_eq!(vm, "panic-vm");
                assert_eq!(marker, "panic(cpu");
                assert!(
                    excerpt.contains("AppleARMPE"),
                    "excerpt should contain panic details: {excerpt}"
                );
            }
            other => panic!("expected ControlError::GuestKernelPanic, got {other:?}"),
        }
        let updated = load_instance_metadata(&state_dir, "panic-vm").expect("reload metadata");
        assert_eq!(updated.state, InstanceState::Failed);

        // Case 2: `Debugger called:` marker must also fast-fail in < 2s.
        write_fake_instance(
            &state_dir,
            "debugger-vm",
            "127.0.0.1",
            closed_port,
            "booting",
            false,
            "mach_kernel: initializing\nDebugger called: <panic>\nBacktrace (CPU 0)\n",
        );

        let start2 = Instant::now();
        let req2 = WaitReadyRequest {
            vm: "debugger-vm".to_string(),
            state_dir: state_dir.clone(),
            timeout: Duration::from_secs(30),
            probe_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(100),
        };
        let err2 =
            wait_ready(&req2).expect_err("wait_ready must fail immediately on Debugger called:");
        let elapsed2 = start2.elapsed();
        assert!(
            elapsed2 < Duration::from_secs(2),
            "Debugger called: must fast-fail in < 2s, took {elapsed2:?}"
        );
        match err2 {
            ControlError::GuestKernelPanic {
                vm,
                marker,
                excerpt,
                ..
            } => {
                assert_eq!(vm, "debugger-vm");
                assert_eq!(marker, "Debugger called:");
                assert!(
                    excerpt.contains("Debugger called:"),
                    "excerpt should contain Debugger called: {excerpt}"
                );
            }
            other => panic!("expected ControlError::GuestKernelPanic, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_logs_tail_and_json_output() {
        let root = unique_temp_dir("logs-json");
        let state_dir = root.join("state");

        let console_content = concat!(
            "line 1: firmware init\n",
            "line 2: kernel loading\n",
            "line 3: panic(cpu 0 caller 0xfffffe0012345678): AppleARMPE\n",
            "line 4: halts\n",
            "line 5: done\n",
        );
        write_fake_instance(
            &state_dir,
            "logs-vm",
            "127.0.0.1",
            22445,
            "failed",
            false,
            console_content,
        );

        let mut req = LogsRequest::new("logs-vm", state_dir.clone());
        req.tail = Some(2);
        req.json = true;

        let report = read_logs(&req).expect("read_logs should succeed");
        assert_eq!(report.vm, "logs-vm");
        assert!(
            report.panic_detected,
            "panic_detected must inspect full log even when --tail limits displayed lines"
        );
        assert!(
            report
                .panic_excerpt
                .as_deref()
                .is_some_and(|e| e.contains("AppleARMPE")),
            "panic_excerpt should include panic line"
        );
        assert_eq!(report.line_count, 2);
        assert_eq!(report.lines, vec!["line 4: halts", "line 5: done"]);

        let json = report.to_json();
        assert!(json.contains("\"vm\": \"logs-vm\""), "json={json}");
        assert!(json.contains("\"panic_detected\": true"), "json={json}");
        assert!(json.contains("\"panic_excerpt\": \""), "json={json}");
        assert!(json.contains("\"line_count\": 2"), "json={json}");
        assert!(json.contains("\"line 4: halts\""), "json={json}");
        assert!(json.contains("\"line 5: done\""), "json={json}");
        assert!(!json.contains("\"line 1: firmware init\""), "json={json}");

        // Also verify follow_logs writes JSON output cleanly when VM is stopped (pid: null).
        req.follow = true;
        let mut buf = Vec::new();
        let followed = follow_logs(&req, &mut buf).expect("follow_logs should succeed");
        assert_eq!(followed.line_count, 2);
        let streamed = String::from_utf8(buf).expect("valid utf8 json");
        assert!(streamed.contains("\"panic_detected\": true"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wait_ready_times_out_without_panic() {
        let root = unique_temp_dir("wait-ready-timeout");
        let state_dir = root.join("state");

        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind temp port");
            l.local_addr().expect("local addr").port()
        };

        write_fake_instance(
            &state_dir,
            "slow-vm",
            "127.0.0.1",
            closed_port,
            "booting",
            false,
            "still booting cleanly...\n",
        );

        let req = WaitReadyRequest {
            vm: "slow-vm".to_string(),
            state_dir: state_dir.clone(),
            timeout: Duration::from_millis(200),
            probe_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(50),
        };
        let err = wait_ready(&req).expect_err("wait_ready should time out on closed port");
        assert!(
            matches!(err, ControlError::ReadinessTimeout { .. }),
            "expected ReadinessTimeout, got {err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_non_loopback_ssh_host_rejected() {
        let root = unique_temp_dir("non-loopback");
        let state_dir = root.join("state");

        write_fake_instance(
            &state_dir,
            "bad-host-vm",
            "0.0.0.0",
            2222,
            "ready",
            false,
            "",
        );

        let err = load_instance_metadata(&state_dir, "bad-host-vm")
            .expect_err("non-loopback ssh_host must be rejected");
        assert!(
            matches!(err, ControlError::NonLoopbackSshHost { .. }),
            "expected NonLoopbackSshHost, got {err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_wait_ready_succeeds_when_sshd_banner_delayed_under_heavy_load() {
        let root = unique_temp_dir("wait-ready-slow-sshd");
        let state_dir = root.join("state");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("local addr").port();

        // Simulate slow macOS sshd banner response (~1.5s delay after TCP accept).
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                thread::sleep(Duration::from_millis(1500));
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n");
                let _ = stream.flush();
            }
        });

        write_fake_instance(
            &state_dir,
            "heavy-load-vm",
            "127.0.0.1",
            port,
            "booting",
            false,
            "AppleARMPE: booting macOS under heavy nested-KVM load\n",
        );

        let req = WaitReadyRequest {
            vm: "heavy-load-vm".to_string(),
            state_dir: state_dir.clone(),
            timeout: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(100),
        };
        let report = wait_ready(&req).expect(
            "wait_ready must succeed when sshd banner arrives after ~1.5s with probe_timeout=5s",
        );
        server.join().expect("join slow mock ssh server");

        assert_eq!(report.vm, "heavy-load-vm");
        assert_eq!(report.ssh_port, port);
        assert_eq!(report.banner, "SSH-2.0-OpenSSH_9.9");
        assert!(
            report.elapsed_ms >= 1400,
            "expected elapsed_ms >= 1400ms, got {}ms",
            report.elapsed_ms
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_sync_direction_validation_and_scp_args() {
        use runner_cli::control::{SyncDirection, SyncRequest, build_scp_args, sync_files};
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            SyncDirection::from_cli_str("push").expect("push"),
            SyncDirection::Push
        );
        assert_eq!(
            SyncDirection::from_cli_str("PULL").expect("pull"),
            SyncDirection::Pull
        );
        assert!(matches!(
            SyncDirection::from_cli_str("sideways"),
            Err(ControlError::InvalidArgument(_))
        ));

        let push_args = build_scp_args(
            "dev-vm",
            "127.0.0.1",
            2222,
            "builder",
            Some(Path::new("/tmp/id_ed25519")),
            15,
            Path::new("/tmp/local-dir"),
            "/Users/builder/work",
            SyncDirection::Push,
        )
        .expect("valid push scp args");
        assert_eq!(push_args[0], "-r");
        assert!(push_args.windows(2).any(|w| w[0] == "-P" && w[1] == "2222"));
        assert!(
            push_args
                .windows(2)
                .any(|w| w[0] == "-i" && w[1] == "/tmp/id_ed25519")
        );
        assert_eq!(
            &push_args[push_args.len() - 2..],
            &["/tmp/local-dir", "builder@127.0.0.1:/Users/builder/work"]
        );

        let pull_args = build_scp_args(
            "dev-vm",
            "127.0.0.1",
            2222,
            "builder",
            None,
            10,
            Path::new("/tmp/out"),
            "/Users/builder/artifacts",
            SyncDirection::Pull,
        )
        .expect("valid pull scp args");
        assert_eq!(
            &pull_args[pull_args.len() - 2..],
            &["builder@127.0.0.1:/Users/builder/artifacts", "/tmp/out"]
        );

        // Reject non-loopback host.
        assert!(matches!(
            build_scp_args(
                "dev-vm",
                "0.0.0.0",
                2222,
                "builder",
                None,
                10,
                Path::new("/tmp/a"),
                "/tmp/b",
                SyncDirection::Push
            ),
            Err(ControlError::NonLoopbackSshHost { .. })
        ));

        // End-to-end sync_files with mock scp binary.
        let root = unique_temp_dir("sync-mock");
        let state_dir = root.join("state");
        write_fake_instance(
            &state_dir,
            "sync-vm",
            "127.0.0.1",
            22444,
            "ready",
            false,
            "",
        );

        let mock_scp = root.join("mock-scp.sh");
        fs::write(&mock_scp, "#!/bin/sh\necho \"MOCK_SCP: $*\"\nexit 0\n").expect("write mock scp");
        fs::set_permissions(&mock_scp, fs::Permissions::from_mode(0o755)).expect("chmod mock scp");

        let mut req = SyncRequest::new(
            "sync-vm",
            PathBuf::from("/tmp/src"),
            "/Users/builder/dst",
            state_dir,
        );
        req.scp_bin = mock_scp;
        req.direction = SyncDirection::Push;

        let res = sync_files(&req).expect("sync_files must succeed with mock scp");
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.contains("-P 22444"));
        assert!(res.stdout.contains("127.0.0.1:/Users/builder/dst"));

        let _ = fs::remove_dir_all(&root);
    }
}
