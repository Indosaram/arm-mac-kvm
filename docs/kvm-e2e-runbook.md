<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Tier B External ARM64 16 KiB KVM E2E Verification Runbook

This runbook covers end-to-end Tier B verification for `arm-mac-kvm` using `scripts/ci-tier-b-kvm-e2e.sh`.
Tier B validates **real hardware-accelerated KVM execution** on an external ARM64 Linux host booted with `CONFIG_ARM64_16K_PAGES=y` and `/dev/kvm` read/write access.

> **IS-5 Non-Substitution Policy:** TCG software emulation (`--accel tcg`) is executed only as an optional Stage 1 diagnostic baseline. **TCG-only execution NEVER satisfies Tier B KVM verification.** If `/dev/kvm` is missing or TCG substitution is attempted for Stage 2, the harness fails fast with exit code `3`.

---

## 1. Supported Tier B Host Targets

All Tier B hosts MUST run Linux on `aarch64` with **16 KiB kernel pages** (`getconf PAGESIZE == 16384`) and accessible `/dev/kvm`.

| Host Platform | CPU Family | Nominal `CNTFRQ_EL0` | Default `pac_profile` | Notes |
| --- | --- | ---: | --- | --- |
| **Ampere Altra / Altra Max** | Neoverse N1 (`0x41`/`0xd0c`) | `25,000,000` Hz (25 MHz) | `arm64-xlate-required` | Requires 16K kernel + `xlate` pre-translation |
| **AWS Graviton4** | Neoverse V2 (`0x41`/`0xd4f`) | `50,000,000` Hz (50 MHz) | `arm64-pac-allowlisted`* | Allowlisted only when `paca`+`pacg`+`fpac`+KVM ptrauth verified |
| **Raspberry Pi 5** | Cortex-A76 / BCM2712 (`0x41`/`0xd0b`) | `54,000,000` Hz (54 MHz) | `arm64-xlate-required` | Boot `kernel_2712.img` (16K pages default on RPi5) |
| **Apple Silicon (Asahi Linux)** | Apple M1–M4 (`0x61`) | `24,000,000` Hz (24 MHz) | `apple-silicon` | Native 16K pages and 24 MHz timer |

\* Non-Apple CPUs default conservatively to `arm64-xlate-required` unless all four PAC criteria are verified by `host-doctor`.

---

## 2. Zero-MacBook-Load CI Handoff Workflow

To avoid compiling Linux, QEMU `vmapple`, `ambrosia`, or `reims-restore` on a developer MacBook, pull the pre-compiled Tier A `ubuntu-24.04-arm` GitHub Actions artifact directly onto your Tier B verification host:

### Step 1: Trigger or Locate a Tier A `ubuntu-24.04-arm` Build

```bash
# List recent Tier A CI runs and note the numeric <run-id>
gh run list --workflow ci.yml --limit 5
```

### Step 2: Run Tier B Remotely Over SSH (Zero Local Build)

Pass `--from-gha-artifact <run-id>` together with `ARM_MAC_KVM_TEST_HOST=user@host` (or `--host user@host`):

```bash
ARM_MAC_KVM_TEST_HOST=ubuntu@10.0.0.42 \
  bash scripts/ci-tier-b-kvm-e2e.sh \
    --from-gha-artifact 1234567890 \
    --base-image macos-27.2.1 \
    --out out/tier-b-kvm-report.json
```

What the harness does automatically:
1. Downloads the ephemeral Tier A `host-stack` artifact via `gh run download <run-id>`.
2. Verifies every file's SHA-256 digest against `build-receipt.json` (and `SHA256SUMS` if present).
3. Uploads the verified artifact bundle and harness script to `ARM_MAC_KVM_TEST_HOST` over SSH/SCP.
4. Executes Stages 0–4 directly on the 16 KiB ARM64 Linux KVM host.
5. Fetches `tier-b-kvm-report.json` back to `--out` and cleans up remote temporary files.

If you already extracted a Tier A artifact locally, pass the directory path instead of a run ID:

```bash
ARM_MAC_KVM_TEST_HOST=ubuntu@10.0.0.42 \
  bash scripts/ci-tier-b-kvm-e2e.sh \
    --from-gha-artifact /tmp/extracted-host-stack \
    --out out/tier-b-kvm-report.json
```

### Step 3: Local Self-Test & Negative QA Gate (MacBook-Safe)

Validate harness logic, JSON report schema, phase ordering, and artifact checksum parsing without a `/dev/kvm` host:

```bash
# Happy-path self-test (exits 0, emits mode="dry-run-harness")
bash scripts/ci-tier-b-kvm-e2e.sh --dry-run-harness --out /tmp/tier-b-dry-run.json
python3 -m json.tool /tmp/tier-b-dry-run.json

# Negative QA gate: MUST exit 3 refusing TCG-only substitution (IS-5)
bash scripts/ci-tier-b-kvm-e2e.sh --simulate-tcg-only --out /tmp/tier-b-tcg-fail.json
```

---

## 3. Execution Stages

| Stage | Name | Verification Performed | Failure Policy |
| --- | --- | --- | --- |
| **Stage 0** | `stage_0_preflight` | Runs `host-doctor --json`; asserts `page_size_bytes == 16384` and `/dev/kvm` R/W access | **Fail-fast (exit 3)**; never falls back to TCG |
| **Stage 1** | `stage_1_tcg_baseline` | Launches ephemeral VM with `--accel tcg`, waits for SSH readiness, destroys VM | Diagnostic baseline only (`counts_as_kvm_verification: false`) |
| **Stage 2** | `stage_2_kvm_gate` | Launches VM with `--accel kvm`, measures CoW clone + boot latency, scans `console.log` for `panic(cpu` / `Debugger called:`, scans `dmesg` for unhandled `ESR_EL2` MSR traps, runs 60-second `CNTFRQ_EL0` wall-clock drift check | **Hard gate**: must have `0` panics, `0` MSR traps, `< 1.0%` timer drift |
| **Stage 3** | `stage_3_guest_workload` | Runs `arm-mac-kvm exec` for `sw_vers`, `uname -m` (`arm64`), `cargo --version`, `bun --version`, ad-hoc `codesign --sign -`, and exit-code parity (`true`→0, `false`→1, `exit 42`→42) | **Hard gate** on `uname == arm64` and exact exit-code parity |
| **Stage 4** | `stage_4_cleanup_immutability` | Runs `arm-mac-kvm destroy`, asserts `0` orphan QEMU PIDs and unchanged base image SHA-256 | **Hard gate** on clean teardown and CoW immutability |

---

## 4. Interpreting `tier-b-kvm-report.json`

| Field | Expected Pass Value | Meaning |
| --- | --- | --- |
| `tier` | `"B-external-arm64-16k-kvm"` | Identifies Tier B external 16K KVM verification |
| `mode` | `"live-kvm"` | Must be `"live-kvm"` for real release sign-off (`"dry-run-harness"` is self-test only) |
| `accel_verified` / `kvm_verified` | `true` | True only when Stage 2–4 passed under real `/dev/kvm` acceleration |
| `host_page_size` | `16384` | Confirmed 16 KiB Linux host kernel page size |
| `pac_profile` | `apple-silicon` / `arm64-pac-allowlisted` / `arm64-xlate-required` | Host PAC classification reported by `host-doctor` |
| `cntfrq_hz` | Positive integer (e.g. `25000000`, `50000000`, `54000000`) | Observed host ARM Generic Timer frequency |
| `boot_seconds` | Numeric (e.g. `< 180.0`) | Wall-clock time from `arm-mac-kvm up` to SSH readiness |
| `cow_clone_seconds` | `< 5.0` | Ephemeral CoW overlay creation + QEMU spawn latency |
| `timer_drift_pct` | `< 1.0` | Guest vs. host wall-clock drift percentage over 60 seconds |
| `unhandled_msr_traps` | `0` | Count of unhandled `ESR_EL2` `S3_*` MSR traps in `dmesg` / console |
| `kernel_panics` | `0` | Count of `panic(cpu` or `Debugger called:` matches in guest console |
| `guest_uname` | `"arm64"` | Confirmed ARM64 macOS guest kernel architecture |
| `exit_code_parity.passed` | `true` | Confirmed `0`, `1`, and `42` exit-code propagation over `arm-mac-kvm exec` |
| `base_image_immutable` | `true` | Base image disk SHA-256 identical before launch and after destroy |
| `orphan_qemu_pids` | `0` | Zero lingering `qemu-system-aarch64` processes for the test VM |
| `tcg_baseline.counts_as_kvm_verification` | `false` | Permanent IS-5 guard confirming TCG never counts as KVM |
| `verdict` | `"PASS"` | Overall Tier B acceptance verdict |

---

## 5. Troubleshooting

### 5.1 Unhandled `ESR_EL2` MSR Traps (`unhandled_msr_traps > 0`)

The Linux kernel patch `patches/linux-kvm/0002-kvm-arm64-apple-msr-trace.patch` adds the `kvm_arm_apple_msr_trace` module parameter (disabled by default) to log every unhandled `S3_*` (`Op0 == 3`) system register trap via `pr_info_ratelimited()`.

1. **Enable tracing** on the Tier B host (either on kernel cmdline `kvm_arm_apple_msr_trace=1` or at runtime):
   ```bash
   echo 1 | sudo tee /sys/module/kvm/parameters/kvm_arm_apple_msr_trace
   ```
2. **Re-run Stage 2 and inspect `dmesg`**:
   ```bash
   dmesg | grep -E 'kvm-arm64: unhandled S3_|Unsupported guest sys_reg access'
   ```
   Example trace line:
   ```text
   kvm-arm64: unhandled S3_6_c15_c1_2 (MRS) PC=0xfffffe0007123450 Rt=x8
   ```
3. **Remediate**: Decode `S3_<op1>_c<CRn>_c<CRm>_<op2>` and add an appropriate RAZ/WI or emulated `sys_reg_desc` entry to `patches/linux-kvm/0001-kvm-arm64-apple-msr-traps.patch`, then rebuild via Tier A CI.

### 5.2 `CNTFRQ_EL0` Wall-Clock Drift (`timer_drift_pct >= 1.0`)

ARMv8-A EL2 does not hardware-rescale `CNTVCT_EL0`. If `timer_drift_pct >= 1.0` (for example, `~4.17%` on 25 MHz Ampere Altra, `~108%` on 50 MHz Graviton, or `~125%` on 54 MHz RPi5):

1. Check `host-doctor --json` to confirm the host `cntfrq_hz` value.
2. Verify `patches/linux-kvm/0004-kvm-arm64-expose-host-cntfrq.patch` is active in the running kernel (`dmesg | grep CNTFRQ_EL0`).
3. Confirm the generated `Ambrosia` bundle encodes the host `cntfrq_hz` into Device Tree `timebase-frequency` and `clock-frequency` and applies the reduced XNU `rtclock` `numer`/`denom` ratio documented in `docs/timer-calibration.md`.

### 5.3 Host Preflight Failures (`Stage 0 BLOCKED`)

- **`page_size_bytes == 4096`**: Boot the Tier A 16 KiB kernel (`CONFIG_ARM64_16K_PAGES=y`) built by `scripts/build-host-stack.sh` before running Tier B.
- **`/dev/kvm` permission denied**: Ensure the operator user is in the `kvm` group (`sudo usermod -aG kvm "$USER"` and start a new login session) and that virtualization extensions (EL2) are enabled in host firmware.
